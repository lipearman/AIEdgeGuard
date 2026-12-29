# Containment: host isolation and throttle removal

## Host isolation (two-person rule)

Host isolation cuts a Wazuh agent's host off the network except for its Wazuh manager. It is the strongest action EdgeGuard can take, so every step is gated:

```
responder A (named account)  POST /api/v1/containment/isolate {agent_id, reason, duration}
  -> policy: agent in host_isolation.allowed_agents, not in protected_agents, TTL <= max_seconds
  -> decision row: status awaiting_second_approval, approvals = [A]
responder B (a different named account)  POST /api/v1/decisions/{id}/approve
  -> 2 distinct people -> executor re-checks the policy
  -> Wazuh manager API: PUT /active-response  command !edgeguard-isolate  [isolate, seconds]
  -> agent script: nftables / Windows Firewall, release timer = TTL
```

| Rule | Where it is enforced |
|---|---|
| The AI cannot propose it | `isolate_host` is not in `policy.yaml` → `allowlist.actions`; the Policy Engine denies it |
| Only allowlisted agents | `host_isolation.allowed_agents` (**empty as shipped** → nothing can be isolated) |
| Never the manager or protected hosts | agent `000` is always protected; `protected_agents` adds more (`003` = ai-edge-server) |
| Two different people | `required_approvals` (minimum 2, even if the file says less); both must be named accounts; the break-glass key gets 403 |
| One person can stop it | any responder can reject while it waits |
| Time-bound | default 900 s, max 3600 s by policy; the agent script also clamps to 60..86400 s |
| Early release | `POST /api/v1/containment/release` (one responder: restoring is the safe direction) |
| Audit | the decision row keeps `proposed_by`, `approvals` (who and when), `decided_by`, `result` |

The executor fails closed. If Wazuh is not configured (`WAZUH_API_URL`, `WAZUH_API_USER`, `WAZUH_API_PASSWORD`), or the agent is not allowlisted at execution time, the decision becomes `failed` and nothing is sent.

### Agent scripts

| OS | Files | Mechanism |
|---|---|---|
| Linux | `edge-guard/containment/linux/edgeguard-isolate` | one nftables table `inet edgeguard_isolate`: drop everything except loopback, manager IPs, DHCP, IPv6 neighbour discovery and the peers in `edgeguard-isolate.allow` |
| Windows | `edge-guard/containment/windows/edgeguard-isolate.cmd` + `.ps1` | two Windows Firewall **block** rules (in/out) over every IPv4 address except the manager(s), plus all IPv6; block rules beat existing allow rules |

Fail-safes in both scripts:

- **Refuse without a manager.** If `ossec.conf` names no manager address, the script refuses, because the host would be unreachable.
- **TTL release.** A release timer removes the rules after the TTL: systemd-run or a detached sleep on Linux, a one-shot SYSTEM scheduled task on Windows that runs late if the host was off.
- **Stale timers.** Each isolation has a token, so a leftover timer from an earlier isolation cannot end a newer one.
- **Reboot.**
  - Linux: the rules are in memory only, so a reboot restores the network.
  - Windows: the rules persist, and the scheduled task still removes them.
- **Dry run.** `--dry-run` / `-DryRun`, or an `edgeguard-isolate.dryrun` file next to `ossec.conf`, prints the rules and changes nothing.

Install (per agent, only after the lab test below):

```
# Linux
sudo install -o root -g wazuh -m 0750 edgeguard-isolate /var/ossec/active-response/bin/
sudo /var/ossec/active-response/bin/edgeguard-isolate --dry-run isolate 900
# Windows (elevated): copy both files to C:\Program Files (x86)\ossec-agent\active-response\bin\
powershell -File "C:\Program Files (x86)\ossec-agent\active-response\bin\edgeguard-isolate.ps1" -Action isolate -DryRun
```

Then add the agent ID to `host_isolation.allowed_agents`.

### What has been tested

| Test | Result |
|---|---|
| API: allowlist, protected agents, TTL clamp, 2 different people, requester cannot self-approve, break-glass refused, reject, fail-closed executor | unit and DB tests (`tests/test_containment.py`) |
| Dashboard: request → second approval by another account → `decided_by` lists both | local test instance |
| Linux script: really isolates and releases inside a container network namespace: manager reachable, everything else blocked; Wazuh JSON on stdin with stdin left open; `delete` command; TTL release; a stale timer is ignored; refusals without a manager or with a bad action | `debian:bookworm-slim` + nftables |
| Windows script: complement ranges, JSON input, refusals, dry run | dry run only |

**Not tested yet:**

- **No real Wazuh agent.** Nothing has run through a real Wazuh manager → agent active response yet.
- **Windows naming.** Whether a Windows agent resolves `!edgeguard-isolate` to the `.cmd` file is not confirmed.
- **Windows firewall path.** The Windows script's real firewall and scheduled-task path has not run.

Do this once on a lab agent before adding any agent to `allowed_agents`.

## Throttle removal

The **Containment** tab lists active per-IP gateway throttles. Each has a **Remove** button (responder), which records a `remove_rate_limit` decision with the operator's name and reason. A throttle also ends on its own TTL. See [Rate limiting](rate-limiting.md).

## Closing old approval requests

A proposed block or throttle lasts at most one hour, so a request that waited a day is about an attack that is over. `expire_cli` closes such requests as one batch. They become `expired`, not `rejected`, because nobody judged them. It never blocks or releases anything, and incidents and evidence stay.

```
docker exec <api> python -m app.expire_cli preview            # older than 24 h; changes nothing
docker exec <api> python -m app.expire_cli apply --before <time> --expect <count> --by <name>
docker exec <api> python -m app.expire_cli undo <batch> --by <name>
```

`preview` prints the exact `apply` command. `apply` changes nothing if the count differs from the preview. Two-person requests are never included. Each batch is written to the audit log.

## Proof that the record was not changed

Every change of a decision (request, approval, rejection, block, undo, deletion) adds one entry to `decision_log`. A database trigger writes it, so a change made with SQL is recorded too. Each entry contains the hash of the one before it: an edited or removed entry breaks the chain.

```
docker exec <api> python -m app.decision_log verify
```

The check also compares the newest entry of each decision with the decision itself. It runs every morning (`update_check.py`), and the Alert Flow page warns signed-in users when it fails or cannot run. Each good run notes the newest hash in `~/aiedge-security/decision-log-heads.txt`, outside the database, and later runs check that the log still contains it.

Limits:

- It shows a change; it does not prevent or repair one. Use a backup for that.
- Decisions from before the log existed were recorded as they were on its first day.
- Requests the policy refused at once are not recorded, unless something changes them later.
- Bans that CrowdSec makes by itself are not decisions of EdgeGuard and are not in this log.
- Somebody with full control of the server can rebuild the log and the noted hashes. A copy of the newest hash on another computer closes that gap.
- After a restore of an older backup the check reports the noted hashes as gone. Move the notes file aside after confirming the restore.

## Code

| Part | File |
|---|---|
| Routes, two-person approval | `edge-ai/api/app/containment.py` |
| Policy and executor | `edge-ai/api/app/agents/defense.py`, `edge-ai/api/app/policy.yaml` |
| Wazuh API client | `edge-ai/api/app/integrations/wazuh_client.py` |
| Approvals columns | `edge-ai/api/app/integrations/db.py` |
| Hash chain | `edge-ai/api/app/decision_log.py` |
| Dashboard | `edge-ai/api/app/static/containment.js`, `dashboard.js` (Approvals) |
| Agent scripts | `edge-guard/containment/` |
| Tests | `edge-ai/api/tests/test_containment.py` |
