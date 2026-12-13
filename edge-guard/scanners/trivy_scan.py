"""Nightly Trivy scan of every running image and the host packages.

An image is unpacked once; later nights only its saved package list is checked
against the new vulnerability database, which takes seconds. Trivy gets no Docker
socket, and no network while scanning. Only new CVEs are reported to EdgeGuard:
those exploited in the wild, or critical ones that have a fix.

  trivy_scan.py            all running images + host, report to EdgeGuard
  trivy_scan.py --gate IMG check one image before a deploy; exit 1 if it must not ship
"""

import collections
import fcntl
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from common import emit, status
from inventory import containers, exposed, known_exploited, public_hosts, run

IMAGE = "aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
WORK = Path.home() / "aiedge-security/trivy"
OFFLINE = ["--skip-db-update", "--skip-java-db-update", "--offline-scan", "--scanners", "vuln"]


def trivy(*args, network="none", mounts=()):
    command = ["docker", "run", "--rm", "--network", network, "--cpus", "1", "--memory", "3g",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{WORK}:/work",
        "-e", "TRIVY_CACHE_DIR=/work/cache", "-e", "TMPDIR=/work/tmp"]  # fmt: skip
    for mount in mounts:
        command += ["-v", mount]
    command += [IMAGE, *args, "--quiet", "--timeout", "20m"]
    done = subprocess.run(command, capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(done.stderr.strip()[-300:])


def update_database():
    trivy("image", "--download-db-only", network="bridge")
    trivy("image", "--download-java-db-only", network="bridge")


def package_list(image_id: str) -> str:
    """Path (inside the container) of the saved package list of one image."""
    key = image_id.split(":")[-1][:24]
    target = WORK / "sbom" / f"{key}.json"
    if not target.exists():
        archive = WORK / "tmp" / f"{key}.tar"
        try:
            run("nice", "docker", "save", image_id, "-o", str(archive))
            try:
                trivy("image", "--input", f"/work/tmp/{key}.tar", "--format", "cyclonedx",
                      "--output", f"/work/tmp/{key}.sbom", *OFFLINE[:3])  # fmt: skip
            except RuntimeError:
                # Trivy cannot read the near-empty layers some builds leave behind.
                archive.unlink(missing_ok=True)
                unpacked_package_list(image_id, key)
            os.replace(WORK / "tmp" / f"{key}.sbom", target)
        finally:
            archive.unlink(missing_ok=True)
    return key


def unpacked_package_list(image_id: str, key: str):
    """Same result from the image's plain file tree. The image is never started."""
    root = WORK / "tmp" / f"{key}.root"
    container = run("docker", "create", "--network", "none", image_id, "true").strip()
    try:
        root.mkdir()
        export = subprocess.Popen(["docker", "export", container], stdout=subprocess.PIPE)
        subprocess.run(
            ["tar", "-x", "-C", str(root), "--no-same-permissions", "--no-same-owner",
             "--delay-directory-restore", "--exclude=dev/*", "--exclude=proc/*"],
            stdin=export.stdout, check=True, capture_output=True,
        )  # fmt: skip
        if export.wait():
            raise RuntimeError("docker export failed")
        trivy("rootfs", f"/work/tmp/{key}.root", "--format", "cyclonedx",
              "--output", f"/work/tmp/{key}.sbom", *OFFLINE[:3])  # fmt: skip
    finally:
        run("docker", "rm", container)
        subprocess.run(["chmod", "-R", "u+rwX", str(root)], capture_output=True)
        shutil.rmtree(root, ignore_errors=True)


def host_package_list() -> str:
    root = WORK / "tmp/host"
    shutil.rmtree(root, ignore_errors=True)
    (root / "var/lib/dpkg").mkdir(parents=True)
    (root / "etc").mkdir()
    shutil.copy("/var/lib/dpkg/status", root / "var/lib/dpkg/status")
    for name in ("os-release", "lsb-release"):
        shutil.copy(f"/etc/{name}", root / "etc" / name)
    trivy("rootfs", "/work/tmp/host", "--format", "cyclonedx", "--output",
          "/work/sbom/host.json", *OFFLINE[:3])  # fmt: skip
    return "host"


def vulnerabilities(key: str) -> list[dict]:
    trivy("sbom", f"/work/sbom/{key}.json", "--format", "json", "--output",
          f"/work/reports/{key}.json", *OFFLINE)  # fmt: skip
    report = json.loads((WORK / "reports" / f"{key}.json").read_text())
    system = (report.get("Metadata") or {}).get("OS") or {}
    if not report.get("Results") and not system.get("Family"):
        # An empty report means "nothing recognised", not "nothing vulnerable".
        raise RuntimeError("no packages recognised")
    unique = {}
    for result in report.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            unique[(v["VulnerabilityID"], v["PkgName"], v["InstalledVersion"])] = v
    return list(unique.values())


def urgent(found: list[dict], exploited: set[str]) -> dict[str, list[dict]]:
    groups = collections.defaultdict(list)
    for v in found:
        if v["VulnerabilityID"] in exploited or (
            v["Severity"] == "CRITICAL" and v.get("FixedVersion")
        ):
            groups[v["VulnerabilityID"]].append(v)
    return groups


def describe(groups: dict[str, list[dict]]) -> list[str]:
    lines = collections.defaultdict(set)
    for cve, items in groups.items():
        for v in items:
            fix = v.get("FixedVersion") or "no fix yet"
            lines[f"{v['PkgName']} {v['InstalledVersion']} -> {fix}"].add(cve)
    return [f"{line}: {', '.join(sorted(cves)[:6])}" for line, cves in sorted(lines.items())][:15]


def report(asset, image, is_public, groups, exploited, totals):
    active = sorted(set(groups) & exploited)
    severity = "critical" if active else "high" if is_public else "medium"
    title = (
        f"{len(active)} vulnerabilities exploited in the wild"
        if active
        else f"{len(groups)} new critical vulnerabilities with a fix"
    )
    emit("trivy", severity, title, asset, f"{asset}|{','.join(sorted(groups))}", {
        "tool": "Trivy software scan",
        "packages": describe(groups),
        "reachable_from_internet": is_public,
        "fixable_totals": totals,
        "note": "Found by version number; whether the app uses the weak code is not checked.",
    }, active + sorted(set(groups) - set(active)))  # fmt: skip


def scan_all():
    update_database()
    hosts, exploited = public_hosts(), known_exploited()
    state_file = WORK / "reported.json"
    reported = json.loads(state_file.read_text()) if state_file.exists() else {}
    targets = {}
    for c in containers():
        item = targets.setdefault(
            c["image_id"], {"image": c["image"], "assets": set(), "public": False}
        )
        item["assets"].add(c["asset"])
        item["public"] = item["public"] or exposed(c, hosts)
    failed, summary = [], []
    jobs = [(lambda i=i: package_list(i), t) for i, t in targets.items()]
    jobs.append(
        (host_package_list, {"image": "Ubuntu packages", "assets": {"server"}, "public": False})
    )
    for prepare, target in jobs:
        asset = ", ".join(sorted(target["assets"]))[:120]
        try:
            found = vulnerabilities(prepare())
        except (RuntimeError, OSError, subprocess.CalledProcessError) as exc:
            failed.append(asset)
            print(f"FAILED {asset} ({target['image']}): {exc}", flush=True)
            continue
        groups = urgent(found, exploited)
        fixable = collections.Counter(v["Severity"] for v in found if v.get("FixedVersion"))
        totals = {s.lower(): fixable[s] for s in ("CRITICAL", "HIGH", "MEDIUM")}
        known = set(reported.get(asset, []))
        new = {cve: items for cve, items in groups.items() if cve not in known}
        if new:
            report(asset, target["image"], target["public"], new, exploited, totals)
        reported[asset] = sorted(groups)
        state_file.write_text(json.dumps(reported, indent=1))
        summary.append({
            "asset": asset, "image": target["image"], "public": target["public"],
            "exploited": sorted(set(groups) & exploited), "fixable": totals,
            "urgent": describe(groups),
        })  # fmt: skip
        print(f"ok {asset}: {totals} new={len(new)}", flush=True)
    (WORK / "summary.json").write_text(json.dumps(summary, indent=1, ensure_ascii=False))
    used = {i.split(":")[-1][:24] for i in targets} | {"host"}
    for folder in ("sbom", "reports"):
        for old in (WORK / folder).glob("*.json"):
            if old.stem not in used:
                old.unlink()
    shutil.rmtree(WORK / "tmp/host", ignore_errors=True)
    status(
        "trivy",
        not failed,
        f"{len(summary)} images checked" + (f", failed: {', '.join(failed)}" if failed else ""),
    )
    return 1 if failed else 0


def gate(image):
    update_database()
    image_id = run("docker", "image", "inspect", "-f", "{{.Id}}", image).strip()
    exploited = known_exploited()
    groups = urgent(vulnerabilities(package_list(image_id)), exploited)
    active = set(groups) & exploited
    for line in describe(groups):
        print("  " + line)
    if groups:
        print(f"BLOCKED: {len(groups)} urgent vulnerabilities, {len(active)} exploited in the wild")
        return 1
    print("PASSED: no exploited or fixable critical vulnerabilities")
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    for name in ("cache", "tmp", "sbom", "reports"):
        (WORK / name).mkdir(parents=True, exist_ok=True)
    with (WORK / ".lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        sys.exit(gate(sys.argv[2]) if sys.argv[1:2] == ["--gate"] else scan_all())
