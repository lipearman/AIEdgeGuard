"""Close approval requests that are too old to act on, as one reversible batch.

    docker exec <api> python -m app.expire_cli preview [--hours 24]
    docker exec <api> python -m app.expire_cli apply --before <time> --expect <count> --by <name>
    docker exec <api> python -m app.expire_cli undo <batch> --by <name>

Every proposed block or throttle lasts at most one hour, so a request that waited a
day describes an attack that is over. Such requests become "expired": nobody judged
them, so they are not "rejected", and nothing is ever blocked or released here.
Incidents and evidence stay untouched. Two-person requests are never included.

`preview` changes nothing and prints the exact `apply` command. `apply` changes
nothing either unless it finds exactly the number of requests that was previewed.
"""

import argparse
import asyncio
import re
import sys
from datetime import UTC, datetime, timedelta

from app import identity
from app.integrations import db

MIN_HOURS = 2  # longer than any proposal can last (policy: max_duration_seconds)
STALE = """status = 'pending_approval' AND required_approvals = 1
   AND action IN ('temporary_ip_block', 'rate_limit') AND created_at < %s"""


async def preview(hours: float) -> None:
    before = (datetime.now(UTC) - timedelta(hours=hours)).replace(microsecond=0)
    async with await db._connect() as conn:
        await conn.set_read_only(True)

        async def rows(sql: str, *args):
            return await (await conn.execute(sql, args)).fetchall()

        total = (await rows(f"SELECT count(*) FROM decisions WHERE {STALE}", before))[0][0]
        kept = await rows(
            f"""SELECT id, created_at, action, severity, policy_reason FROM decisions
                 WHERE status IN ('pending_approval','awaiting_second_approval')
                   AND NOT ({STALE}) ORDER BY id DESC LIMIT 20""", before)
        groups = await rows(
            f"""SELECT created_at::date, action, severity, policy_verdict, count(*),
                       count(DISTINCT target) FROM decisions WHERE {STALE}
                 GROUP BY 1, 2, 3, 4 ORDER BY 1 DESC, 5 DESC""", before)
    print(f"Would expire {total} requests created before {before.isoformat()}\n")
    print(f"{'day':<12}{'action':<20}{'severity':<10}{'policy':<18}{'count':>7}{'targets':>9}")
    for day, action, severity, verdict, count, targets in groups:
        print(f"{day!s:<12}{action:<20}{severity:<10}{verdict:<18}{count:>7}{targets:>9}")
    print(f"\nStay open (newest {len(kept)}):")
    for id_, created, action, severity, reason in kept:
        print(f"  #{id_} {created:%Y-%m-%d %H:%M} {action} {severity}: {reason}")
    if total:
        print(f"\nTo do it:\n  python -m app.expire_cli apply --before {before.isoformat()} --expect {total} --by <name>")


async def apply(before: datetime, expect: int, by: str) -> None:
    if before.tzinfo is None or before > datetime.now(UTC) - timedelta(hours=MIN_HOURS):
        sys.exit(f"--before needs a time zone and must be at least {MIN_HOURS} hours ago")
    batch = f"expired-{datetime.now(UTC):%Y%m%dT%H%M%SZ}"
    async with await db._connect() as conn:
        cur = await conn.execute(
            f"UPDATE decisions SET status = 'expired', result = %s, decided_by = %s WHERE {STALE}",
            (batch, f"{by} (cli)", before))
        if cur.rowcount != expect:
            await conn.rollback()
            sys.exit(f"Nothing changed: found {cur.rowcount} requests, expected {expect}. Run preview again.")
        await conn.commit()
    await identity.audit("expire_decisions", by, via="cli", batch=batch, count=expect)
    print(f"Expired {expect} requests. Undo: python -m app.expire_cli undo {batch} --by <name>")


async def undo(batch: str, by: str) -> None:
    if not re.fullmatch(r"expired-\d{8}T\d{6}Z", batch):
        sys.exit("not a batch name")
    async with await db._connect() as conn:
        cur = await conn.execute(
            """UPDATE decisions SET status = 'pending_approval', result = '', decided_by = ''
                WHERE status = 'expired' AND result = %s""", (batch,))
        await conn.commit()
    await identity.audit("unexpire_decisions", by, via="cli", batch=batch, count=cur.rowcount)
    print(f"Reopened {cur.rowcount} requests")


def _hours(value: str) -> float:
    hours = float(value)
    if not MIN_HOURS <= hours <= 24 * 365:
        raise argparse.ArgumentTypeError(f"from {MIN_HOURS} hours to a year")
    return hours


async def main(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(prog="expire_cli", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("preview").add_argument("--hours", type=_hours, default=24)
    p = sub.add_parser("apply")
    p.add_argument("--before", type=datetime.fromisoformat, required=True)
    p.add_argument("--expect", type=int, required=True)
    p.add_argument("--by", required=True)
    p = sub.add_parser("undo")
    p.add_argument("batch")
    p.add_argument("--by", required=True)
    a = parser.parse_args(argv)
    if a.cmd == "preview":
        await preview(a.hours)
    elif a.cmd == "apply":
        await apply(a.before, a.expect, a.by)
    else:
        await undo(a.batch, a.by)


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1:]))
