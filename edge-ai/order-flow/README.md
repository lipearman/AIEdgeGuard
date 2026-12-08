# EdgeGuard on Order Flow Board

This integration uses the React board, responsive board, chart geometry, palette and stylesheet from [Order Flow Board](https://github.com/roan-maverick/Order-Flow-Board/tree/d17ef6063d953df594d4399c926395cb2ae7a9e4), under the included MIT license.

The EdgeGuard adapter requests the same-origin telemetry API with `shape=order`. One track represents a retained source, destination and outcome combination. HTTP events, unverified HTTP responses and AppSec blocks keep their own provenance. The activity index is a signed square-root transform of the count in each time bin relative to the busiest displayed bin. The value in a card is the exact retained count for that track.

From this directory, run `npm ci` and `npm run build` to generate the assets served by FastAPI at `/gateway-flow`. The EdgeGuard Docker build also compiles them. The previous implementation can be opened at `/gateway-flow-classic`.
