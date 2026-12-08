# Project Comparison

Open **Defense Arena → Project Comparison** to compare an application's normal
HTTP response on its internal Docker route and its route through Traefik.
Viewers can read prior runs. Analysts can run checks and record results from
existing reports. A named login or the existing Operation Key is required.

Register projects on the server with `COMPARISON_PROJECTS_JSON` in the API
container environment. Each entry represents one deployment and exposes its
name, environment, and operator-declared version in the selector.

```json
[
  {
    "id": "portal-staging",
    "name": "Portal API",
    "environment": "Staging",
    "version": "v1.4.2",
    "direct": "http://portal-api:8000/health",
    "protected": "http://traefik:8080/portal/health",
    "protected_host": "portal.example.test",
    "protected_router": "portal-staging@file",
    "ids_destination": "192.0.2.10",
    "wazuh_agent_id": "001"
  }
]
```

Use an internal network reachable from the API for the Docker endpoint. The
operator registers two read-only health URLs for the same deployment. The
optional protected host selects the Traefik virtual host for an internal
listener. Set the router to the exact `RouterName` in the access log. Checks
send one GET per route, stop at response headers, and record an HTTP status,
elapsed time, or connection outcome. Redirects and response bodies are skipped.
Repeat checks are rate limited per project.

The Protected result looks up a unique Traefik row by request ID, host, router,
and the run time window. The gateway must retain the `X-Request-ID` header for
correlation. CrowdSec, Suricata, and Wazuh events are checked in the same run
window. An explicit sensor request ID links an event to a route. Optional
IDS destination and Wazuh agent bindings are saved with each new run and show
matching events as candidates with the route undetermined. CrowdSec events
matching the gateway peer and request target are also candidates. Only a
matching request ID and real CrowdSec block evidence identify a 403 as a WAF
block. Imported results retain HTTP summaries and references.

The optional `edge-ai/autobot` container uses Python 3.13 and AutoBot 0.1.1.
Set `COMPARISON_AUTOBOT_URL` to its internal URL. Its review endpoint accepts
only projected evidence and returns correlation counts and AutoBot's
deterministic triage of linked CrowdSec block findings. It needs neither
model credentials nor database access. Keep the endpoint on the internal
network shared with the API. Project Comparison uses the same analyst gate
for reviews and checks.

After AutoBot checks the evidence, EdgeGuard requests a Thai summary from the
configured Ollama instance using `OLLAMA_URL` and `OLLAMA_MODEL`. The model
receives only projected evidence, status and latency. The UI shows the model
name, its summary and limitations, and evidence references validated against
the input. If the model is unavailable, AutoBot's evidence result still
returns. The model output is advisory and has no access to response actions.

Successful analyses are recorded per run with their timestamp, model, and
projected evidence snapshot. Reopening a run loads its most recent analysis
without a model call. The review history lists earlier results. Failed or
busy analyses leave prior results available.

To record an existing Red Team result, select its project and open
**บันทึกผลรายงาน Red Team**. Enter the results manually or open a JSON
summary to prefill the form. The browser reads the file locally and submits
the structured results after operator confirmation. The original report
stays with its owner. The UI accepts files up to 32 KB.

```json
{
  "project_id": "portal-staging",
  "version": "v1.4.2",
  "case": "ASSESS-01",
  "direct": {"reference": "REPORT-01-D", "status": 200, "latency_ms": 24},
  "protected": {"reference": "REPORT-01-P", "status": 403, "latency_ms": 31}
}
```

Select **เลือกรอบก่อนหน้า** to compare an older run of the same project,
environment, case and collection method. The table displays observed HTTP
results and latency differences per route. A single pair of measurements is
insufficient to establish typical overhead or confirm remediation.
