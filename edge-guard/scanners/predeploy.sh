#!/usr/bin/env bash
# Check, build and deploy the EdgeGuard API. Run on the developer PC from a clean commit.
#
#   predeploy.sh            Semgrep -> tests -> build -> Trivy; stops there
#   predeploy.sh --deploy   the same, then deploys if everything passed
#
# Stops on a serious Semgrep finding, a failed test, or an image with a CVE that is
# exploited in the wild or critical with a fix. Needs: semgrep on PATH, SSH to the server,
# PYTHON pointing at a Python with the API requirements installed.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
TOOLS=~/.edgeguard-tools  # two venvs: semgrep, and api with edge-ai/api/requirements.txt
export PATH="$TOOLS/semgrep/Scripts:$TOOLS/semgrep/bin:$PATH"
[ -x "$TOOLS/api/Scripts/python.exe" ] && PYTHON=${PYTHON:-$TOOLS/api/Scripts/python.exe}
SERVER=${SERVER:-ai-edge-server}; PYTHON=${PYTHON:-python}
export PYTHONUTF8=1 SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0 PYTHONDONTWRITEBYTECODE=1
[ -z "$(git status --porcelain)" ] || { echo "Commit first: the image is built from the last commit"; exit 1; }
REV=$(git rev-parse --short HEAD); IMG=edge-ai-api:$REV
OUT=$(mktemp -d); trap 'rm -rf "$OUT"' EXIT

echo "1/4 Semgrep"
semgrep scan --metrics=off --quiet --timeout 60 --exclude tests --json -o "$OUT/s.json" \
  --config p/python --config p/javascript --config p/owasp-top-ten --config p/dockerfile --config p/secrets edge-ai edge-guard
ssh -o BatchMode=yes "$SERVER" 'cd ~/aiedge-security/scanners && python3 semgrep_report.py' < "$OUT/s.json"
"$PYTHON" -I - "$OUT/s.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
bad = [r for r in d["results"] if r["extra"]["severity"] == "ERROR"]
for r in bad:
    print(f"  {r['path']}:{r['start']['line']} {r['check_id'].split('.')[-1]}")
print(f"  {len(d['paths']['scanned'])} files, {len(d['results'])} findings, {len(bad)} serious")
sys.exit(bool(bad))
PY
echo "2/4 Tests"
"$PYTHON" -m unittest discover -s edge-ai/api/tests > "$OUT/t" 2>&1 || { tail -40 "$OUT/t"; exit 1; }
tail -1 "$OUT/t"
echo "3/4 Build $IMG"
git -c core.autocrlf=false archive --format=tar HEAD:edge-ai | ssh -o BatchMode=yes "$SERVER" \
  "docker build -q -t $IMG -f api/Dockerfile --label org.opencontainers.image.revision=$REV -"
echo "4/4 Trivy"
ssh -o BatchMode=yes "$SERVER" "cd ~/aiedge-security/scanners && python3 trivy_scan.py --gate $IMG"
if [ "${1:-}" = --deploy ]; then
  ssh -o BatchMode=yes "$SERVER" "~/aiedge-apps/aiedgeguard/deploy-api.sh $IMG </dev/null"
else
  echo "All checks passed. Deploy with: predeploy.sh --deploy"
fi
