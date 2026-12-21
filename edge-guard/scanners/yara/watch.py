"""Scan new or changed upload files with YARA. Reads only; never deletes files.

Mounts: /watch/<app>/... (read-only), /rules/*.yar, the findings spool.
Files that were there before the first run are scanned once as well.
"""

import hashlib
import os
import time
from pathlib import Path

import yara
from common import emit, status

WATCH = Path("/watch")
MAX_BYTES = 50 * 1024 * 1024
INTERVAL = 30


def load_rules():
    sources = {p.stem: str(p) for p in sorted(Path("/rules").glob("*.yar"))}
    sources["local"] = "/app/local.yar"
    return yara.compile(filepaths=sources), tuple(
        (p, os.stat(p).st_mtime_ns) for p in sources.values()
    )


def files():
    for folder, _, names in os.walk(WATCH):
        for name in names:
            path = Path(folder, name)
            try:
                info = path.lstat()
            except OSError:
                continue
            if path.is_symlink() or not path.is_file():
                continue
            yield path, (info.st_ino, info.st_size, info.st_mtime_ns)


def scan(rules, path, size) -> bool:
    app, *rest = path.relative_to(WATCH).parts
    matches = rules.match(str(path), timeout=60)
    if not matches:
        return False
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    emit(
        "yara",
        "high",
        f"File matches {matches[0].rule}",
        f"{app}: {'/'.join(rest)}"[-120:],
        f"{app}|{digest}|{','.join(sorted(m.rule for m in matches))}",
        {
            "tool": "YARA file scan",
            "rules": [
                {"rule": m.rule, "description": str(m.meta.get("description", ""))[:200]}
                for m in matches[:5]
            ],
            "file_type": path.suffix[:10],
            "size_bytes": size,
            "sha256": digest,
            "note": "Pattern match only. The file was not changed or removed.",
        },
    )
    return True


def main():
    seen, rules, version = {}, None, None
    while True:
        errors = 0
        try:
            current = tuple((p, os.stat(p).st_mtime_ns) for p, _ in version or ())
            if rules is None or current != version:
                rules, version = load_rules()
                seen = {}
        except (OSError, yara.Error) as exc:
            status("yara", False, f"Rules could not be loaded: {type(exc).__name__}")
            time.sleep(INTERVAL)
            continue
        present, skipped = {}, 0
        for path, identity in files():
            present[path] = identity
            if seen.get(path) == identity:
                continue
            if identity[1] > MAX_BYTES:
                skipped += 1
                continue
            try:
                if scan(rules, path, identity[1]):
                    print("MATCH", path.relative_to(WATCH).parts[0], flush=True)
            except (OSError, yara.Error):
                errors += 1
                present[path] = None  # try again next time
        seen = present
        apps = len([d for d in WATCH.iterdir() if d.is_dir()])
        status(
            "yara",
            errors == 0,
            f"{len(present)} files in {apps} upload folders, {errors} unreadable, {skipped} over 50 MB",
        )
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
