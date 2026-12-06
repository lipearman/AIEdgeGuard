"""Operator view / manual rollback of gateway throttles (rate_limit action).

    docker exec <api> python -m app.throttle_cli list
    docker exec <api> python -m app.throttle_cli remove 203.0.113.9

Throttles also expire on their own (Redis TTL = the decision's duration).
"""

import asyncio
import json
import sys

from app.agents import defense
from app.integrations import throttle_store


async def _main(argv: list[str]) -> int:
    if argv[:1] == ["list"]:
        print(json.dumps(await throttle_store.list_throttles(), indent=2))
        return 0
    if len(argv) == 2 and argv[0] == "remove":
        result = await defense.execute(
            "remove_rate_limit", argv[1], 0, justification="operator rollback (throttle_cli)"
        )
        print(json.dumps(result))
        return 0 if result.get("ok") else 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main(sys.argv[1:])))
