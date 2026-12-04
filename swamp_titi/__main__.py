import argparse
import json
from pathlib import Path

from .delta import compute_delta
from .index import index_apk_target


def main():
    parser = argparse.ArgumentParser(description="Inventory Android release artifacts offline.")
    commands = parser.add_subparsers(dest="command", required=True)
    index = commands.add_parser("index", help="Index an APK or split-APK directory")
    index.add_argument("target", type=Path)
    index.add_argument("output", type=Path, help="New directory for this inventory")
    index.add_argument("--jadx", action="store_true", help="Use jadx from PATH if available")
    diff = commands.add_parser("diff", help="Compare two index.json files")
    diff.add_argument("old", type=Path)
    diff.add_argument("new", type=Path)
    args = parser.parse_args()
    if args.command == "index":
        if args.output.exists():
            parser.error("Choose a new output directory for this inventory")
        index_apk_target(args.target, args.output, run_jadx=args.jadx)
        print(args.output / "index.json")
    else:
        previous = json.loads(args.old.read_text(encoding="utf-8"))
        current = json.loads(args.new.read_text(encoding="utf-8"))
        print(json.dumps(compute_delta(previous, current), indent=2))


if __name__ == "__main__":
    main()
