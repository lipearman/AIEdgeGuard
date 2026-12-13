"""Which running containers are reachable from the internet through the gateway."""

import json
import re
import subprocess

import yaml

GATEWAY = "aiedge-primary-gateway"
# Deliberately vulnerable or not ours to fix: never scanned.
SKIP_IMAGE = re.compile(r"attack-lab|juice-shop|dvwa")


def run(*args, **kwargs) -> str:
    return subprocess.run(args, check=True, capture_output=True, text=True, **kwargs).stdout


def containers() -> list[dict]:
    ids = run("docker", "ps", "-q").split()
    result = []
    for c in json.loads(run("docker", "inspect", *ids)) if ids else []:
        if SKIP_IMAGE.search(c["Config"]["Image"]):
            continue
        labels = c["Config"].get("Labels") or {}
        names = {c["Name"].strip("/")}
        for network in c["NetworkSettings"]["Networks"].values():
            names.update(network.get("Aliases") or [])
        service = labels.get("com.docker.compose.service") or c["Name"].strip("/")
        app = labels.get("coolify.resourceName")
        result.append(
            {
                "image_id": c["Image"],
                "image": c["Config"]["Image"],
                "names": names,
                # Stable across deploys (container names from Coolify are not).
                "asset": f"{app}/{service}" if app and app not in service else service,
            }
        )
    return result


def public_hosts() -> set[str]:
    """Host names behind routers on an internet (Funnel) entrypoint."""
    http = yaml.safe_load(
        run("docker", "exec", GATEWAY, "cat", "/etc/traefik/runtime/routes.yaml")
    )["http"]
    hosts = {GATEWAY}
    for router in http["routers"].values():
        if not any(e.startswith("funnelroot") for e in router.get("entryPoints") or []):
            continue
        service = http["services"].get(str(router.get("service")).split("@")[0]) or {}
        for server in (service.get("loadBalancer") or {}).get("servers") or []:
            match = re.match(r"https?://([^:/]+)", server.get("url", ""))
            if match:
                hosts.add(match.group(1))
    return hosts


def exposed(container: dict, hosts: set[str]) -> bool:
    return bool(container["names"] & hosts)


def known_exploited() -> set[str]:
    """Active CISA KEV entries from the EdgeGuard database."""
    name = run("docker", "ps", "--format", "{{.Names}}", "--filter", "name=^postgres-kdz0ri6")
    output = run(
        "docker", "exec", name.split()[0], "psql", "-U", "edgeguard", "-d", "edgeguard",
        "-Atc", "select cve from known_vulnerabilities where active",
    )  # fmt: skip
    return set(output.split())
