"""Tamper-evident log of approvals and blocks (hash chain).

    docker exec <api> python -m app.decision_log verify

A database trigger adds one entry to decision_log for every change of a decision,
whoever makes it: the API, a command line tool or someone with SQL. Each entry holds
the hash of the entry before it, so a later edit or a removed entry breaks the chain.
Decisions the policy refused at once are left out until something changes them: there
are thousands a day and nothing was approved or blocked.

verify also compares the last entry of each decision with the decision itself, which
finds a change made with the trigger switched off. It cannot prevent a change, and
somebody who controls the database can rebuild the whole chain. That is why the daily
check keeps the newest hash in a file outside the database and passes the earlier ones
back in (--known -). A copy kept on another computer is stronger still.
"""

import argparse
import asyncio
import hashlib
import json
import re
import sys

from psycopg import IsolationLevel

from app.integrations import db

AUTO_DENIED = "(d.policy_verdict = 'deny' AND d.status = 'rejected')"

SCHEMA = f"""
CREATE TABLE IF NOT EXISTS decision_log (
    seq       bigint PRIMARY KEY,
    prev_hash text NOT NULL,
    entry     text NOT NULL,  -- JSON exactly as it was hashed
    hash      text NOT NULL   -- sha256(prev_hash || entry)
);
CREATE OR REPLACE FUNCTION reject_decision_log_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'The decision log is append-only'; END; $$;
CREATE OR REPLACE TRIGGER immutable_decision_log BEFORE UPDATE OR DELETE OR TRUNCATE ON decision_log
    FOR EACH STATEMENT EXECUTE FUNCTION reject_decision_log_mutation();

CREATE OR REPLACE FUNCTION decision_log_state(d decisions) RETURNS jsonb LANGUAGE sql STABLE
    SET TimeZone = 'UTC' SET search_path = public, pg_temp AS $$
    SELECT to_jsonb(d) - 'policy_checks' || jsonb_build_object('policy_checks_sha256',
           encode(sha256(convert_to(d.policy_checks::text, 'UTF8')), 'hex'));
$$;
CREATE OR REPLACE FUNCTION decision_log_append(op text, d decisions) RETURNS void LANGUAGE plpgsql
    SET TimeZone = 'UTC' SET search_path = public, pg_temp AS $$
DECLARE last_seq bigint; last_hash text; line text;
BEGIN
    -- One writer at a time, until its transaction ends: two entries must not share a predecessor.
    PERFORM pg_advisory_xact_lock(727201, 1);
    SELECT seq, hash INTO last_seq, last_hash FROM decision_log ORDER BY seq DESC LIMIT 1;
    last_seq := coalesce(last_seq, 0) + 1;
    last_hash := coalesce(last_hash, repeat('0', 64));
    line := jsonb_build_object('seq', last_seq, 'at', clock_timestamp(), 'op', op, 'db_user', session_user,
                               'decision_id', d.id, 'state', decision_log_state(d))::text;
    INSERT INTO decision_log VALUES (last_seq, last_hash, line,
        encode(sha256(convert_to(last_hash || line, 'UTF8')), 'hex'));
END; $$;
CREATE OR REPLACE FUNCTION decision_log_change() RETURNS trigger LANGUAGE plpgsql
    SET search_path = public, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM decision_log_append('delete', OLD);
    ELSIF TG_OP = 'UPDATE' OR NOT (NEW.policy_verdict = 'deny' AND NEW.status = 'rejected') THEN
        PERFORM decision_log_append(lower(TG_OP), NEW);
    END IF;
    RETURN NULL;
END; $$;
CREATE OR REPLACE TRIGGER decision_log_change AFTER INSERT OR UPDATE OR DELETE ON decisions
    FOR EACH ROW EXECUTE FUNCTION decision_log_change();
-- First start: record the decisions made before the log existed, as they are now.
DO $$
DECLARE r decisions;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM decision_log) THEN
        FOR r IN SELECT d.* FROM decisions d WHERE NOT {AUTO_DENIED} ORDER BY d.id LOOP
            PERFORM decision_log_append('baseline', r);
        END LOOP;
    END IF;
END; $$;
"""


async def init_schema() -> None:
    async with await db._connect() as conn:
        await conn.execute(SCHEMA)
        await conn.commit()


def link(prev_hash: str, entry: str) -> str:
    return hashlib.sha256((prev_hash + entry).encode()).hexdigest()


def differs(logged: dict, current: dict) -> list[str]:
    """Fields that changed. A column added or dropped after the entry is no change."""
    return sorted(k for k in logged.keys() & current.keys() if logged[k] != current[k])


async def verify(known: dict[int, str] | None = None) -> dict:
    """Check the chain, the earlier hashes and the decisions themselves."""
    problems: list[str] = []
    last: dict[int, tuple[int, str, dict]] = {}  # decision id -> newest entry
    waiting = dict(known or {})
    seq, head = 0, "0" * 64
    async with await db._connect() as conn:
        # One snapshot for the log and the decisions, whatever is written meanwhile
        await conn.set_isolation_level(IsolationLevel.REPEATABLE_READ)
        async with conn.cursor("decision_log") as cur:
            await cur.execute("SELECT seq, prev_hash, entry, hash FROM decision_log ORDER BY seq")
            async for found_seq, prev_hash, entry, digest in cur:
                if found_seq != seq + 1:
                    problems.append(f"entries {seq + 1} to {found_seq - 1} are missing")
                elif prev_hash != head:
                    problems.append(f"entry {found_seq} does not continue entry {seq}")
                try:
                    data = json.loads(entry)
                    if link(prev_hash, entry) != digest or data["seq"] != found_seq:
                        problems.append(f"entry {found_seq} was changed")
                    last[data["decision_id"]] = (found_seq, data["op"], data["state"])
                except (ValueError, KeyError, TypeError):
                    problems.append(f"entry {found_seq} was changed")
                seq, head = found_seq, digest
                if waiting.pop(found_seq, digest) != digest:
                    problems.append(f"entry {found_seq} is not the one noted earlier: the log was rebuilt")
        problems += [f"entry {n} was noted earlier and is gone" for n in sorted(waiting)]
        async with conn.cursor("decisions_now") as cur:
            await cur.execute(
                f"""SELECT d.id, decision_log_state(d) FROM decisions d
                     WHERE NOT {AUTO_DENIED} OR d.id = ANY(%s) ORDER BY d.id""", (list(last),))
            async for decision_id, current in cur:
                entry_seq, op, logged = last.pop(decision_id, (0, "", {}))
                if not entry_seq:
                    problems.append(f"decision {decision_id} is not in the log")
                elif op == "delete":
                    problems.append(f"decision {decision_id} is back after entry {entry_seq} deleted it")
                elif changed := differs(logged, current):
                    problems.append(f"decision {decision_id} was changed outside the log: {', '.join(changed)}")
        problems += [f"decision {n} was deleted outside the log" for n, (_, op, _) in sorted(last.items())
                     if op != "delete"]
    return {"ok": not problems, "entries": seq, "head": head, "count": len(problems), "problems": problems[:20]}


def parse_known(text: str) -> dict[int, str]:
    """Lines "<entry> <hash>"; anything after the hash is ignored."""
    known: dict[int, str] = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        found = re.match(r"(\d{1,18}) ([0-9a-f]{64})(\s|$)", line)
        if not found or known.get(int(found[1]), found[2]) != found[2]:
            raise ValueError(f"line {number} of the known hashes is not readable")
        known[int(found[1])] = found[2]
    return known


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.decision_log", description=__doc__.split("\n")[0])
    parser.add_argument("cmd", choices=["verify"])
    parser.add_argument("--known", help='file with earlier "<entry> <hash>" lines, - for standard input')
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    text = ""
    if args.known == "-":
        text = sys.stdin.read()
    elif args.known:
        with open(args.known, encoding="utf-8") as handle:
            text = handle.read()
    try:
        known = parse_known(text)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    result = asyncio.run(verify(known))
    if args.json:
        print(json.dumps(result))
    else:
        print(f"{'OK' if result['ok'] else 'PROBLEM'}: {result['entries']} entries, {result['count']} problems")
        for problem in result["problems"]:
            print(f"  {problem}")
        print(f"newest: {result['entries']} {result['head']}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
