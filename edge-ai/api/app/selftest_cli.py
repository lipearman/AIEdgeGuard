"""Remove the made-up alert of edge-guard/scanners/pipeline_test.py.

    docker exec <api> python -m app.selftest_cli remove <alert id>

Deletes one incident and its decisions, and only if the alert carries the
self-test's own name, belongs to no campaign and had nothing executed for it.
Any other id is refused, so this cannot remove real evidence.
"""

import asyncio
import sys

from app.integrations import db

ASSET = "edgeguard-selftest"
TITLE = "Pipeline self-test (synthetic, not a real finding)"


async def remove(alert_id: str) -> bool:
    async with await db._connect() as conn:
        cur = await conn.execute(
            """
            DELETE FROM incidents i
             WHERE alert_id = %s AND source = 'semgrep' AND source_ip = '' AND campaign_id IS NULL
               AND event->'event'->>'asset' = %s AND event->'event'->>'title' = %s
               AND NOT EXISTS (SELECT 1 FROM decisions d
                                WHERE d.incident_alert_id = i.alert_id
                                  AND (d.executed_at IS NOT NULL
                                       OR d.status NOT IN ('rejected', 'pending_approval')))
            """,
            (alert_id, ASSET, TITLE),
        )
        if cur.rowcount != 1:
            await conn.rollback()
            return False
        await conn.execute("DELETE FROM decisions WHERE incident_alert_id = %s", (alert_id,))
        await conn.commit()
        return True


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] != "remove":
        print("usage: python -m app.selftest_cli remove <alert id>", file=sys.stderr)
        return 2
    if asyncio.run(remove(argv[1])):
        print("removed")
        return 0
    print("refused: not a self-test alert, or already gone", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
