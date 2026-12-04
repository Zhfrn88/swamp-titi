"""Offline tools for JSON evidence and BB V13 artifact manifests."""
import argparse
import hashlib
import json
import re
from pathlib import Path

from .redact import redact_data


def check_manifest(manifest: Path) -> int:
    entries = json.loads(manifest.read_text(encoding="utf-8-sig"))["artifacts"]
    if not isinstance(entries, dict) or not entries:
        raise ValueError("Expected a nonempty artifacts mapping")
    directory = manifest.resolve().parent
    for name, entry in entries.items():
        if not isinstance(entry, dict) or entry.get("file") != name:
            raise ValueError("Artifact key and file field must match")
        if not name.endswith(".json") or not all(c.isalnum() or c in "._-" for c in name):
            raise ValueError("Invalid artifact filename")
        target = (directory / name).resolve()
        if target.parent != directory or target == manifest.resolve():
            raise ValueError("Invalid artifact location")
        digest = entry.get("sha256")
        size = entry.get("bytes")
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError("Invalid SHA-256 field")
        if type(size) is not int or size < 0 or target.stat().st_size != size:
            raise ValueError(f"Size mismatch for {name}")
        with target.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"Digest mismatch for {name}")
    return len(entries)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("redact", help="Print a redacted JSON document").add_argument("input", type=Path)
    commands.add_parser("check", help="Check files listed in a local manifest").add_argument("manifest", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "check":
            print(f"Verified artifacts: {check_manifest(args.manifest)}")
        else:
            data = json.loads(args.input.read_text(encoding="utf-8-sig"))
            print(json.dumps(redact_data(data), indent=2, ensure_ascii=True))
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
