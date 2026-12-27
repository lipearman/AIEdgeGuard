"""Send one made-up finding through the live system and check every step.

  python3 pipeline_test.py          run on ai-edge-server; about 1-2 minutes
  python3 pipeline_test.py --keep   leave the made-up alert in place to look at

It takes the same path as a real scanner finding: sensor folder, collector,
database, queue, AI, evidence check, policy. It names no IP address, so no block
or rate limit can come of it, and it is removed again afterwards. Costs one AI call.
The result is saved for the Dashboard, where anyone can read it: a failure there
names only the step; the reason is in this script's own output.

Not covered: the network, host and WAF sensors themselves, and an actual block.
Standard library only. Exit code 0 = every step passed.
"""

import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

import common

API = os.environ.get("EDGEGUARD_API", "http://127.0.0.1:18099")
CONTAINER = os.environ.get("EDGEGUARD_API_CONTAINER", "api-kdz0ri6ufzyyfkqxpwgwz1h1")
TOOL = "semgrep"
ASSET = "edgeguard-selftest"  # app/selftest_cli.py removes nothing without this name
WAIT = {"collected": 45, "queued": 90, "analysed": 240, "decided": 90}
POLL = 3


class Failed(Exception):
    pass


def get(path):
    try:
        with urllib.request.urlopen(API + path, timeout=20) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise Failed(f"API answered HTTP {exc.code}") from exc
    except (OSError, ValueError) as exc:
        raise Failed(f"API not reachable: {exc}") from exc


def alert(alert_id):
    return get(f"/api/v1/alert-flow/incident/{alert_id}")


def wait(step, alert_id, ready, hint):
    end = time.monotonic() + WAIT[step]
    while True:
        row = alert(alert_id)
        if row and ready(row):
            return row
        if time.monotonic() >= end:
            raise Failed(f"nothing after {WAIT[step]} s. {hint}")
        time.sleep(POLL)


def health():
    state = get("/health") or {}
    bad = {k: v for k, v in state.items() if k != "llm_provider" and v != "ok"}
    if bad or "postgres" not in state:
        raise Failed(", ".join(f"{k}: {v}" for k, v in bad.items()) or "no health data")
    return ", ".join(k for k in state if k != "llm_provider") + " all ok"


def send():
    """Write the finding; returns its alert id. Its line stays in the file: the
    collector remembers how far it has read, so the file must only grow."""
    fingerprint = f"{ASSET}|{uuid.uuid4().hex}"
    common.emit(TOOL, "low", "Pipeline self-test (synthetic, not a real finding)", ASSET, fingerprint, {
        "tool": "EdgeGuard pipeline self-test",
        "rule": "selftest.synthetic",
        "file": "/selftest/example.py",
        "note": "Made-up finding that checks the pipeline. There is nothing to fix.",
    })  # fmt: skip
    digest = hashlib.sha256(f"{TOOL}\x1f{fingerprint}".encode()).hexdigest()[:24]
    return f"{TOOL}-{digest}"


def clean(alert_id):
    done = subprocess.run(
        ["docker", "exec", CONTAINER, "python", "-m", "app.selftest_cli", "remove", alert_id],
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    if done.returncode:
        raise Failed((done.stderr or done.stdout).strip()[-200:] or "removal failed")
    if alert(alert_id):
        raise Failed("the made-up alert is still there")
    return "made-up alert removed"


def check_analysis(row):
    analysis = row["analysis"]
    how = (analysis.get("execution_provenance") or {}).get("execution")
    if how != "model":
        raise Failed(f"stored without an AI answer ({how}): {str(analysis.get('reasoning'))[:120]}")
    return f"{analysis['execution_provenance'].get('returned_model')}: {analysis.get('attack_type')}"


def check_evidence(row):
    result = row["analysis"].get("grounding") or {}
    if result.get("status") not in ("supported", "unsupported", "nothing_to_check"):
        raise Failed("the evidence check did not run")
    return f"{result['status']}, {result.get('checked', 0)} identifiers checked"


def check_decision(row):
    for decision in row["decisions"]:
        if decision.get("executed_at") or decision["status"] not in ("rejected", "pending_approval"):
            raise Failed(f"unexpected action: {decision['action']} is {decision['status']}")
    latest = row["decisions"][0]
    return f"{latest['policy_verdict']}, nothing executed"


def main(keep=False):
    started, failed, sent, steps = time.monotonic(), None, None, []

    def step(name, action):
        nonlocal failed
        begin = time.monotonic()
        try:
            detail = action()
        except Exception as exc:  # an unexpected answer is a failed step too
            failed = failed or name
            print(f"[FAIL] {name}: {exc if isinstance(exc, Failed) else repr(exc)}", flush=True)
            raise
        steps.append(name)
        text = detail if isinstance(detail, str) else ""
        print(f"[PASS] {name}" + (f": {text}" if text else "") + f" ({time.monotonic() - begin:.0f}s)", flush=True)
        return detail

    try:
        step("1 services healthy", health)
        name = sent = send()
        step("2 finding collected into the database", lambda: wait(
            "collected", name, lambda r: True, "Is the sensor collector running? (telemetry.py)"))
        step("3 queued for analysis", lambda: wait(
            "queued", name, lambda r: r["queued_at"] or r["analysis"], "Check the watcher and Redis."))
        row = step("4a answer received", lambda: wait(
            "analysed", name, lambda r: r["analysis"], "The worker may be behind a queue, or the AI is not answering."))
        step("4b written by the AI", lambda: check_analysis(row))
        step("5 AI's citations checked against the evidence", lambda: check_evidence(row))
        row = step("6a policy decided", lambda: wait(
            "decided", name, lambda r: r["decisions"], "Check the decision loop. (decider.py)"))
        step("6b nothing blocked", lambda: check_decision(row))
    except Exception as exc:
        failed = failed or repr(exc)
    finally:
        if sent and keep:
            print(f"[KEPT] {sent}")
        elif sent:
            try:
                step("7 cleaned up", lambda: clean(sent))
            except Exception as exc:
                print(f"Remove {sent} by hand: {exc}")
    took = f"{time.monotonic() - started:.0f}s"
    print(f"{'FAIL' if failed else 'PASS'}: pipeline test, {took}")
    common.status("pipeline", not failed, f"Failed at step {failed}" if failed else f"{len(steps)} checks passed in {took}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main("--keep" in sys.argv[1:]))
