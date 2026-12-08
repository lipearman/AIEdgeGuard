"""Send recently committed Gateway Flow records over one shared DB listener."""

import asyncio
import json
import logging
from collections import defaultdict
from contextlib import suppress

from fastapi import APIRouter, HTTPException
from fastapi.encoders import jsonable_encoder
from fastapi.responses import StreamingResponse
from psycopg.rows import dict_row

from app import gateway_flow
from app.integrations import db

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/gateway-flow/live", tags=["Gateway Flow"])
TICKER_SIZE = 16
MAX_BATCH = 500
MAX_CONNECTIONS = 64
CHANNEL = "edgeguard_gateway_live"
# Requests for this page's API must not trigger another browser refresh.
INCLUDE_REQUEST = """split_part(path, '?', 1) !~
    '^(/AIEdgeGuard|/aiedge)?/api/v1/gateway-flow(/|$)'"""
SCHEMA = """
CREATE OR REPLACE FUNCTION edgeguard_notify_gateway_live()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_ARGV[0] = 'requests' THEN
        PERFORM pg_notify('edgeguard_gateway_live', 'requests:' || id::text)
        FROM new_records
        WHERE split_part(path, '?', 1) !~ '^(/AIEdgeGuard|/aiedge)?/api/v1/gateway-flow(/|$)';
    ELSE
        PERFORM pg_notify('edgeguard_gateway_live', 'incidents:' || id::text)
        FROM new_records
        WHERE source IN ('suricata','wazuh') OR (source = 'crowdsec' AND kind = 'waf');
    END IF;
    RETURN NULL;
END;
$$;
DROP TRIGGER IF EXISTS edgeguard_gateway_live_requests ON gateway_requests;
CREATE TRIGGER edgeguard_gateway_live_requests AFTER INSERT ON gateway_requests
REFERENCING NEW TABLE AS new_records FOR EACH STATEMENT
EXECUTE FUNCTION edgeguard_notify_gateway_live('requests');
DROP TRIGGER IF EXISTS edgeguard_gateway_live_incidents ON incidents;
CREATE TRIGGER edgeguard_gateway_live_incidents AFTER INSERT ON incidents
REFERENCING NEW TABLE AS new_records FOR EACH STATEMENT
EXECUTE FUNCTION edgeguard_notify_gateway_live('incidents');
"""


async def init_schema():
    async with await db._connect() as conn:
        await conn.execute(SCHEMA)
        await conn.commit()


async def read_records(request_ids=None, incident_ids=None, layer=None):
    """Read a batch once per API worker, or recent history for a new subscriber."""
    output = defaultdict(list)
    async with await db._connect() as conn, conn.cursor(row_factory=dict_row) as cur:
        if layer == "http" or request_ids:
            condition = "TRUE" if layer else "id = ANY(%s)"
            values = () if layer else (request_ids,)
            limit = TICKER_SIZE if layer else MAX_BATCH
            await cur.execute(
                f"""SELECT {gateway_flow.REQUEST_FIELDS}, collected_at AS received_at
                    FROM gateway_requests WHERE {condition} AND {INCLUDE_REQUEST}
                    ORDER BY id DESC LIMIT %s""",
                (*values, limit),
            )
            output["http"].extend(
                (row["received_at"], gateway_flow.request_record(row))
                for row in await cur.fetchall()
            )
        if layer or incident_ids:
            if layer:
                condition = "source = %s"
                values = (gateway_flow.SOURCES[layer],)
            else:
                condition = "id = ANY(%s)"
                values = (incident_ids,)
            await cur.execute(
                f"""SELECT {gateway_flow.INCIDENT_FIELDS} FROM incidents
                    WHERE {condition} AND (
                        source IN ('suricata','wazuh') OR
                        (source = 'crowdsec' AND kind = 'waf')
                    ) ORDER BY id DESC LIMIT %s""",
                (*values, TICKER_SIZE if layer else MAX_BATCH),
            )
            layers = {source: name for name, source in gateway_flow.SOURCES.items()}
            for row in await cur.fetchall():
                output[layers[row["source"]]].append(
                    (row["created_at"], gateway_flow.incident_record(row))
                )

    messages = {}
    for name, records in output.items():
        records.sort(key=lambda item: item[0], reverse=True)
        messages[name] = [record for _, record in records[:TICKER_SIZE]]
    return messages


class LiveFeed:
    def __init__(self):
        self.ready = False
        self.clients = {}
        self.pending = asyncio.Queue(maxsize=MAX_BATCH * 4)

    def publish(self, layer, payload):
        for queue, selected in self.clients.items():
            if layer is not None and selected != layer:
                continue
            if queue.full() or payload is None:
                while not queue.empty():
                    queue.get_nowait()
                queue.put_nowait(None)
            else:
                queue.put_nowait(payload)

    async def listen(self):
        while True:
            try:
                async with await db._connect() as conn:
                    await conn.set_autocommit(True)
                    await conn.execute(f"LISTEN {CHANNEL}")
                    self.ready = True
                    async for notice in conn.notifies():
                        collection, _, value = notice.payload.partition(":")
                        if (
                            collection not in ("requests", "incidents")
                            or not value.isdecimal()
                            or len(value) > 19
                        ):
                            continue
                        identifier = int(value)
                        if identifier > 9223372036854775807:
                            continue
                        try:
                            self.pending.put_nowait((collection, identifier))
                        except asyncio.QueueFull:
                            self.publish(None, None)
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("Gateway Flow notification listener disconnected")
            finally:
                self.ready = False
                self.publish(None, None)
            await asyncio.sleep(2)

    async def dispatch(self):
        while True:
            collection, identifier = await self.pending.get()
            await asyncio.sleep(0.15)
            batch = defaultdict(set, {collection: {identifier}})
            for _ in range(MAX_BATCH - 1):
                try:
                    collection, identifier = self.pending.get_nowait()
                except asyncio.QueueEmpty:
                    break
                batch[collection].add(identifier)
            if not self.clients:
                continue
            try:
                records = await read_records(
                    request_ids=list(batch["requests"]),
                    incident_ids=list(batch["incidents"]),
                )
                for layer, rows in records.items():
                    if rows:
                        self.publish(layer, event("telemetry", rows))
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("Could not read Gateway Flow live records")
                self.publish(None, None)

    async def run(self):
        listener = asyncio.create_task(self.listen())
        try:
            await self.dispatch()
        finally:
            listener.cancel()
            with suppress(asyncio.CancelledError):
                await listener


feed = LiveFeed()


def event(name, records):
    data = json.dumps(jsonable_encoder(records), separators=(",", ":"))
    return f"event: {name}\ndata: {data}\n\n"


@router.get("/{layer}")
async def stream(layer: gateway_flow.Layer):
    if not feed.ready or len(feed.clients) >= MAX_CONNECTIONS:
        raise HTTPException(503, "Live feed temporarily unavailable")

    async def send():
        queue = asyncio.Queue(maxsize=8)
        feed.clients[queue] = layer
        try:
            recent = await read_records(layer=layer)
            yield "retry: 2500\n\n"
            yield event("snapshot", recent.get(layer, []))
            while True:
                try:
                    message = await asyncio.wait_for(queue.get(), timeout=12)
                except TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                if message is None:
                    break
                yield message
        except Exception:
            log.exception("Gateway Flow event stream disconnected")
        finally:
            feed.clients.pop(queue, None)

    return StreamingResponse(
        send(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store, no-transform", "X-Accel-Buffering": "no"},
    )
