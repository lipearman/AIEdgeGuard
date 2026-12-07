# Independent evidence sign-off

An [evidence case](candidate-case-graphs.md) links events from several sensors. A [consistency check](case-evidence-checks.md) re-reads the retained evidence and pins the result. A **sign-off** adds human judgment on top: one analyst (the maker) states why the pinned check supports the case. A **different** analyst (the checker) then confirms or disputes it.

## Rules

- **Two named people.** Maker and checker must both be named accounts (password + TOTP), and the checker cannot be the maker. The break-glass Operation Key cannot sign. See [Operator identity](identity.md).
- **One pinned check.** A sign-off refers to one case and one saved check of that case. It never uses a recomputed result.
- **One checker decision.** It is final; a second one gets 409. Both tables are append-only.

## Outcome

The server derives the outcome; nobody types it.

| Outcome | When |
|---|---|
| `awaiting_checker` | the maker signed and no checker has decided yet |
| `disputed` | the checker disagreed |
| `independently_verified` | the checker confirmed, **and** the pinned check is `consistent_with_retained_evidence`, **and** the consistent nodes come from at least **two sensor families** |
| `confirmed_limited` | the checker confirmed, but the evidence is from one family or the check was not fully consistent |

The sensor families are:

| Family | Sources |
|---|---|
| gateway | `http_gateway` and `crowdsec` (CrowdSec reads the gateway's own log, so it is not independent of it) |
| network_ids | `suricata` |
| host | `wazuh` |

Policy records do not count.

**What it does not mean:** "Independently verified" means two people and two sensor families agree with the retained evidence. It is not proof of causation, attacker identity or sensor authenticity.

## API and UI

```
POST /api/v1/evidence-signoffs              {case_id, check_id, rationale}   maker (analyst)
POST /api/v1/evidence-signoffs/{id}/check   {verdict: confirmed|disputed, rationale}   checker
GET  /api/v1/evidence-signoffs?case_id=...
```

In the dashboard, open a case, then *Evidence consistency & analyst review*, then *Independent sign-off*.

| Part | File |
|---|---|
| API | `edge-ai/api/app/signoffs.py` |
| UI | `edge-ai/api/app/static/signoffs.js` (mounted by `case-checks.js`) |
| Tests | `edge-ai/api/tests/test_signoffs.py` |
