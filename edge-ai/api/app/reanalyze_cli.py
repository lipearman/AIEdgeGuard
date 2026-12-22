"""Analyze incidents the AI skipped, one representative per repeated pattern.

    docker exec <api> python -m app.reanalyze_cli preview
    docker exec <api> python -m app.reanalyze_cli requeue --groups 250 --by <name>
    docker exec <api> python -m app.reanalyze_cli copy --by <name>
    docker exec <api> python -m app.reanalyze_cli uncopy <batch> --by <name>

A burst of one alert (the same source, kind, reason and source IP) produces
thousands of identical incidents. When the daily LLM limit, a timeout or a lost
queue left them unanalyzed, analyzing each again would spend thousands of calls
on one answer. Instead:

- `requeue` puts back the newest skipped incident of each pattern that has no
  model analysis yet, so the normal worker analyzes it (redaction, daily limit
  and pacing all apply). Patterns with the most incidents go first.
- `copy` gives every skipped incident the newest model analysis of its pattern,
  recording which incident it came from. Run it once the representatives are done.

The watcher also runs the copy by itself every few minutes (`auto_copy`), so a
bad answer or a timeout no longer waits for a person. It leaves alone the tool
findings skipped by the daily limit: the watcher gives those a fresh turn.

No approval request is created: every incident here already has a decision row,
and the decision loop only handles incidents without one. Nothing is blocked.
"""

import argparse
import asyncio
import re
import sys
from datetime import UTC, datetime

from app import identity
from app.integrations import db

SKIPPED = "('skipped_daily_limit','timeout','invalid_answer','lost_from_queue')"
EXECUTION = "analysis->'execution_provenance'->>'execution'"
KEY = "source, kind, reason, source_ip"
MODELLED = f"""SELECT DISTINCT ON ({KEY}) {KEY}, id, alert_id, analysis
                 FROM incidents WHERE {EXECUTION} = 'model'
                ORDER BY {KEY}, analyzed_at DESC NULLS LAST, id DESC"""


async def _rows(conn, sql, *args):
    return await (await conn.execute(sql, args)).fetchall()


async def preview() -> None:
    async with await db._connect() as conn:
        await conn.set_read_only(True)
        rows = await _rows(conn, f"""
            WITH skipped AS (SELECT {KEY}, count(*) AS n FROM incidents
                              WHERE {EXECUTION} IN {SKIPPED} GROUP BY {KEY}),
                 modelled AS ({MODELLED})
            SELECT s.source, count(*), sum(s.n),
                   count(*) FILTER (WHERE m.id IS NOT NULL),
                   sum(s.n) FILTER (WHERE m.id IS NOT NULL)
              FROM skipped s LEFT JOIN modelled m USING (source, kind, reason, source_ip)
             GROUP BY 1 ORDER BY 3 DESC""")
        waiting = (await _rows(conn, f"""
            SELECT count(*) FROM incidents
             WHERE analysis IS NULL AND ({KEY}) IN (
                   SELECT {KEY} FROM incidents WHERE {EXECUTION} IN {SKIPPED})"""))[0][0]
    print(f"{'source':<12}{'patterns':>9}{'incidents':>11}{'ready':>8}{'copyable':>10}")
    totals = [0, 0, 0, 0]
    for source, patterns, incidents, ready, copyable in rows:
        values = [patterns, incidents, ready, copyable or 0]
        totals = [t + v for t, v in zip(totals, values)]
        print(f"{source:<12}{values[0]:>9}{values[1]:>11}{values[2]:>8}{values[3]:>10}")
    print(f"{'total':<12}{totals[0]:>9}{totals[1]:>11}{totals[2]:>8}{totals[3]:>10}")
    print(f"\n{totals[0] - totals[2]} patterns need a representative analyzed (one LLM call each).")
    print(f"{waiting} representatives are waiting for the worker now.")
    print("'ready' patterns already have a model analysis; `copy` can use it now.")


async def requeue(groups: int, by: str) -> None:
    async with await db._connect() as conn:
        cur = await conn.execute(f"""
            WITH skipped AS (
                SELECT {KEY}, max(id) AS rep, count(*) AS n FROM incidents
                 WHERE {EXECUTION} IN {SKIPPED} GROUP BY {KEY}),
                 modelled AS ({MODELLED}),
                 waiting AS (SELECT DISTINCT {KEY} FROM incidents WHERE analysis IS NULL),
                 pick AS (
                SELECT s.rep FROM skipped s
                  LEFT JOIN modelled m USING (source, kind, reason, source_ip)
                  LEFT JOIN waiting w USING (source, kind, reason, source_ip)
                 WHERE m.id IS NULL AND w.source IS NULL
                 ORDER BY s.n DESC, s.rep DESC LIMIT %s)
            UPDATE incidents SET analysis = NULL, analyzed_at = NULL, queued_at = NULL
             WHERE id IN (SELECT rep FROM pick)""", (groups,))
        count = cur.rowcount
        await conn.commit()
    await identity.audit("reanalyze_requeue", by, via="cli", count=count)
    print(f"Queued {count} representatives for analysis. Run `copy` once they are done.")


async def copy_skipped(by: str, via: str = "cli", keep_daily_limit: tuple = ()) -> tuple[int, str]:
    """Copy the pattern's model analysis to its skipped incidents.

    Incidents of the sources in keep_daily_limit that were skipped by the daily
    limit are left for requeue_skipped. Returns (count, batch)."""
    batch = f"copied-{datetime.now(UTC):%Y%m%dT%H%M%SZ}"
    async with await db._connect() as conn:
        cur = await conn.execute(f"""
            WITH src AS ({MODELLED})
            UPDATE incidents i
               SET analysis = src.analysis || jsonb_build_object('execution_provenance', jsonb_build_object(
                       'execution', 'copied_from_representative',
                       'representative_incident_id', src.id,
                       'representative_alert_id', src.alert_id,
                       'representative_provenance', src.analysis->'execution_provenance',
                       'previous_execution', i.analysis->'execution_provenance'->>'execution',
                       'batch', %s::text,
                       'recorded_at', now())),
                   analyzed_at = now()
              FROM src
             WHERE (i.source, i.kind, i.reason, i.source_ip) = (src.source, src.kind, src.reason, src.source_ip)
               AND i.{EXECUTION} IN {SKIPPED}
               AND NOT (i.{EXECUTION} = 'skipped_daily_limit' AND i.source = ANY(%s))""",
            (batch, list(keep_daily_limit)))
        count = cur.rowcount
        await conn.commit()
    if count or via == "cli":
        await identity.audit("reanalyze_copy", by, via=via, batch=batch, count=count)
    return count, batch


async def auto_copy() -> int:
    """Run by the watcher: no person needed for a bad answer or a timeout."""
    from app.tool_findings import KINDS

    count, batch = await copy_skipped(AUTO_BY, via="watcher", keep_daily_limit=tuple(KINDS))
    if count:
        sys.stderr.write(f"[watcher] copied representative analyses to {count} incidents ({batch})\n")
    return count


AUTO_BY = "system (auto copy)"


async def copy(by: str) -> None:
    count, batch = await copy_skipped(by)
    print(f"Copied analyses to {count} incidents. Undo: python -m app.reanalyze_cli uncopy {batch} --by <name>")


async def uncopy(batch: str, by: str) -> None:
    if not re.fullmatch(r"copied-\d{8}T\d{6}Z", batch):
        sys.exit("not a batch name")
    async with await db._connect() as conn:
        cur = await conn.execute(f"""
            UPDATE incidents
               SET analysis = jsonb_build_object(
                     'attack_type', 'analysis_skipped', 'severity', severity, 'confidence', 0.0,
                     'reasoning', 'Not analyzed; a copied analysis was removed.',
                     'needs_human_review', true,
                     'recommended_action', jsonb_build_object('action_type', 'none', 'duration_seconds', 0, 'target', ''),
                     'execution_provenance', jsonb_build_object(
                       'execution', analysis->'execution_provenance'->>'previous_execution',
                       'uncopied_from', %s::text, 'recorded_at', now()))
             WHERE {EXECUTION} = 'copied_from_representative'
               AND analysis->'execution_provenance'->>'batch' = %s""", (batch, batch))
        count = cur.rowcount
        await conn.commit()
    await identity.audit("reanalyze_uncopy", by, via="cli", batch=batch, count=count)
    print(f"Removed copied analyses from {count} incidents")


def _groups(value: str) -> int:
    n = int(value)
    if not 1 <= n <= 1000:
        raise argparse.ArgumentTypeError("from 1 to 1000")
    return n


async def main(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(prog="reanalyze_cli", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("preview")
    p = sub.add_parser("requeue")
    p.add_argument("--groups", type=_groups, required=True)
    p.add_argument("--by", required=True)
    sub.add_parser("copy").add_argument("--by", required=True)
    p = sub.add_parser("uncopy")
    p.add_argument("batch")
    p.add_argument("--by", required=True)
    a = parser.parse_args(argv)
    if a.cmd == "preview":
        await preview()
    elif a.cmd == "requeue":
        await requeue(a.groups, a.by)
    elif a.cmd == "copy":
        await copy(a.by)
    else:
        await uncopy(a.batch, a.by)


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1:]))
