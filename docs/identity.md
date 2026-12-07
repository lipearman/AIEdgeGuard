# Operator identity: named accounts, roles and MFA

Every state-changing API call needs a principal. There are three ways to get one:

| Principal | How | Role | Counts as a person? |
|---|---|---|---|
| Named account | username + password + 6-digit TOTP code → HttpOnly session cookie | its own role | **yes** |
| Break-glass | `X-Operation-Key` header with the shared `OPERATION_KEY` | admin | no |
| Ungated | `OPERATION_KEY` is empty (dev/tests only) | admin | no |

"Counts as a person" matters for the two-person rules: the second approval of a host isolation and both sides of an [evidence sign-off](evidence-signoff.md) must be named accounts, and they must be **different** accounts. The break-glass key keeps working for emergencies, but every write it makes is recorded in the audit log as `break_glass_write`.

## Roles

Each role includes the ones below it.

| Role | Can |
|---|---|
| `viewer` | read everything (the same as not logged in), and log in |
| `analyst` | write cases, checks, reviews, assets, evaluations, triage; sign evidence |
| `responder` | everything above, plus approve or reject decisions, remove throttles, request or release host isolation |
| `admin` | everything (reserved for administration; break-glass is admin) |

The server enforces roles (`identity.require(role)` on each endpoint). The dashboard hides nothing on its own authority: a refused action shows the server's message.

## Accounts

Accounts are created on the server with the CLI. Passwords are read from the terminal (never from arguments or the environment), and the TOTP key is printed once, to be added to an authenticator app.

```
docker exec -it <api> python -m app.identity_cli create alice --role responder
docker exec -it <api> python -m app.identity_cli list
docker exec -it <api> python -m app.identity_cli set-role alice analyst
docker exec -it <api> python -m app.identity_cli disable alice      # also ends her sessions
docker exec -it <api> python -m app.identity_cli enable alice
docker exec -it <api> python -m app.identity_cli reset-password alice
docker exec -it <api> python -m app.identity_cli reset-mfa alice    # prints a new TOTP key
docker exec -it <api> python -m app.identity_cli unlock alice
docker exec -it <api> python -m app.identity_cli audit --limit 50
```

## Security details

- **Passwords:** scrypt (n = 2^14, r = 8, p = 1, 16-byte salt). At least 12 characters. Unknown usernames take the same time as wrong passwords.
- **TOTP:** RFC 6238 (SHA-1, 30 s, 6 digits), ±1 step of clock skew. A code cannot be used twice: the last accepted step is stored.
- **Lockout:** 5 failures lock the account for 15 minutes (HTTP 429).
- **Sessions:** a random 256-bit token in the `eg_session` cookie (HttpOnly, SameSite=Strict, Secure on HTTPS and `*.ts.net`). Only its SHA-256 hash is stored. Sessions expire after 2 h idle or 12 h total. They end at once on logout, disable, password reset or MFA reset. A role change applies from the next request, because the role is read live.
- **CSRF:** cookie-authenticated writes must carry `X-EdgeGuard-Request: 1`. Browsers cannot add that header cross-site without CORS, which the API does not allow.
- **Audit:** `edgeguard_auth_audit` is append-only (a trigger rejects UPDATE and DELETE). It records account changes, logins (ok and failed), logouts and break-glass writes, with the client IP. The client IP is the rightmost `X-Forwarded-For` entry, which the gateway writes.
- **Audit labels:** records written by a named account carry `user_session_totp:<username>`. Records written with the key still say `shared_operation_key`.

## Dashboard

LOGIN opens a dialog with username, password and code. "Break-glass: Operation Key" is folded underneath. The header badge shows `user · ROLE`, `BREAK-GLASS · ADMIN`, or `READ-ONLY`.

## Code

| Part | File |
|---|---|
| Accounts, sessions, gate, routes | `edge-ai/api/app/identity.py` |
| CLI | `edge-ai/api/app/identity_cli.py` |
| Login UI | `edge-ai/api/app/static/auth.js` |
| Tests | `edge-ai/api/tests/test_identity.py` |
