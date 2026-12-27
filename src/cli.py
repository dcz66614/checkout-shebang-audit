"""Command-line entry point for the CheckoutShebang auditor."""

import argparse
import json

from core import audit


def main():
    parser = argparse.ArgumentParser(description="Audit interpreter entry after Git checkout conversion.")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("audit", help="Audit a repository at one commit")
    command.add_argument("source", metavar="repo-path-or-clone-url")
    command.add_argument("--ref", metavar="SHA", help="Commit or ref in the clone (default HEAD)")
    command.add_argument("--json", action="store_true", help="Print machine-readable observations")
    args = parser.parse_args()
    result = audit(args.source, args.ref)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        if result.get("commit"):
            print(f"Commit {result['commit']}")
        for row in result["launchers"]:
            categories = ", ".join(row["categories"])
            exposure = "exposed" if row["exposure"] else "unexposed"
            reason = f" ({row['reason']})" if row.get("reason") else ""
            print(f"{row['path']!r}  {row['code']}  {categories}  {exposure}{reason}")
        print(f"Repository verdict {result['code']}")
        if result.get("reason"):
            print(result["reason"])
        if result.get("detail"):
            print(result["detail"])
    return {"N": 0, "E": 0, "F": 1}.get(result["code"], 2)


if __name__ == "__main__":
    raise SystemExit(main())
