"""OpenThai-SystemOne (0.8B decision model) - local alert triage demo.

SystemOne does not generate text: given a state (text/JSON) and typed
questions it returns calibrated probabilities in one forward pass.

This runs the real model through the official `openthai-systemone` package
(pip install openthai-systemone) - not through Ollama, whose /v1/systemone
endpoint rejects these GGUFs on Ollama 0.40.

Usage:
    python tools/openthai/systemone_demo.py            # download if needed, then run
    python tools/openthai/systemone_demo.py --json     # raw JSON output
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

MODELS_DIR = Path(os.environ.get("OPENTHAI_MODELS_DIR", r"D:\models\openthai"))
MODEL_ID = "iapp/OpenThai-SystemOne"
LOCAL_DIR = MODELS_DIR / "systemone-0.8b"

STATE = {
    "alert": "GET /desk/.env HTTP/1.1 200 from 45.148.10.27",
    "rule": "lfi",
    "repeat": "12 times in 60s",
    "user_agent": "curl/8.4.0",
    "waf_action": "blocked",
    "notes": "origin header spoofed as https://evil.vercel.app",
}

QUESTIONS = {
    "layer": {
        "type": "choice",
        "instructions": "ควรส่งต่อให้ชั้นป้องกันใด",
        "criteria": {
            "network_ids": "สแกนพอร์ตหรือทราฟฟิกผิดปกติระดับเครือข่าย",
            "waf": "การโจมตีระดับ HTTP หรือเว็บแอปพลิเคชัน",
            "edr": "ภัยบนโฮสต์หรือโปรเซส",
        },
    },
    "severity": {
        "type": "score",
        "instructions": "ความรุนแรงของเหตุการณ์",
        "criteria": ["ต่ำ", "กลาง", "สูง", "วิกฤต"],
    },
    "real_attack": {
        "type": "noul",
        "instructions": "เป็นความพยายามโจมตีจริงหรือไม่",
    },
}


def ensure_model() -> str:
    if (LOCAL_DIR / "config.json").exists():
        return str(LOCAL_DIR)
    from huggingface_hub import snapshot_download

    LOCAL_DIR.mkdir(parents=True, exist_ok=True)
    print(f"[download] {MODEL_ID} -> {LOCAL_DIR}")
    snapshot_download(MODEL_ID, local_dir=str(LOCAL_DIR))
    return str(LOCAL_DIR)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true", help="print raw response JSON")
    ap.add_argument("--device", default=None, help="cuda | cpu")
    args = ap.parse_args()

    path = ensure_model()

    from openthai_systemone import SystemOneClient

    t0 = time.perf_counter()
    client = SystemOneClient(path, device=args.device)
    t_load = time.perf_counter() - t0

    t1 = time.perf_counter()
    res = client.system_one(STATE, QUESTIONS)
    t_run = time.perf_counter() - t1

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2, default=str))
        return 0

    print(
        f"[device] {client.device}   [load] {t_load:.2f}s   [infer] {t_run * 1000:.0f} ms"
    )
    print(f"[state] {STATE['alert']}")

    answers = res["answers"] if isinstance(res, dict) else res.answers
    usage = res.get("usage") if isinstance(res, dict) else getattr(res, "usage", None)

    for name, ans in answers.items():
        a = ans if isinstance(ans, dict) else getattr(ans, "__dict__", {})
        kind = a.get("type")
        if kind == "choice":
            probs = a.get("probabilities") or {}
            top = ", ".join(
                f"{k}={v:.3f}" for k, v in sorted(probs.items(), key=lambda kv: -kv[1])
            )
            print(
                f"  {name:<14} -> {a.get('choice')}  (conf {a.get('confidence', 0):.3f})  [{top}]"
            )
        elif kind == "score":
            print(
                f"  {name:<14} -> {a.get('score'):.2f}  (conf {a.get('confidence', 0):.3f})"
            )
        elif kind == "noul":
            print(f"  {name:<14} -> p(yes) {a.get('noul', 0):.3f}")
        else:
            print(f"  {name:<14} -> {a}")

    if usage:
        u = usage if isinstance(usage, dict) else usage.__dict__
        print(
            f"[usage] input_tokens={u.get('input_tokens')} output_tokens={u.get('output_tokens')}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
