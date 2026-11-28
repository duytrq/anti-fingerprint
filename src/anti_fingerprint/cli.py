"""English-language command line interface for Nginx anti-fingerprinting."""

import argparse
from pathlib import Path
import subprocess
import sys

from .catalog import SIGNALS, UserError, catalog, describe, resolve_names
from .deploy import Deployment, digest, read
from .nginx import Config, Nginx


def parser():
    root = argparse.ArgumentParser(
        prog="anti-fingerprint",
        description="Install technology fingerprints in an existing Nginx site.",
        epilog="Run without a subcommand for interactive setup.",
    )
    commands = root.add_subparsers(dest="command")

    def nginx_options(target):
        target.add_argument("--config", metavar="PATH", help="Path to the main nginx.conf file")
        target.add_argument("--nginx", default="nginx", metavar="PATH", help="Nginx executable")
        target.add_argument("--prefix", metavar="PATH", help="Nginx instance prefix (nginx -p)")

    nginx_options(root)
    catalog_parser = commands.add_parser("list", help="Browse or inspect technology rules offline")
    catalog_parser.add_argument("query", nargs="?", help="Technology name or search term")

    for name, description in {
        "preview": "Show signals, requirements and the Nginx configuration diff",
        "apply": "Install fingerprints and reload Nginx",
        "status": "Show installed rules and local configuration changes",
        "rollback": "Undo the latest change for a site",
    }.items():
        command = commands.add_parser(name, help=description, description=description)
        command.add_argument("--site", metavar="NAME", help="Configured server_name")
        command.add_argument("--block", metavar="ID", help="Select a specific server block")
        if name in ("preview", "apply"):
            command.add_argument("--tech", metavar="NAME[,NAME...]", required=True,
                                 help="Technology names from the list command")
            command.add_argument("--expand-implies", action="store_true",
                                 help="Include technologies implied by the selected rules")
        if name in ("apply", "rollback"):
            command.add_argument("--yes", action="store_true", help="Apply without prompting")
        # Suppressed subcommand defaults let either option position work.
        command.add_argument("--config", metavar="PATH", default=argparse.SUPPRESS,
                             help="Path to the main nginx.conf file")
        command.add_argument("--nginx", metavar="PATH", default=argparse.SUPPRESS,
                             help="Nginx executable")
        command.add_argument("--prefix", metavar="PATH", default=argparse.SUPPRESS,
                             help="Nginx instance prefix (nginx -p)")
    return root


def show_catalog(query):
    items = catalog()
    if query:
        matches = [item for item in items if query.casefold() in item["name"].casefold()]
        exact = next((item for item in matches if query.casefold() == item["name"].casefold()), None)
        if exact:
            print(exact["name"])
            exact = describe(exact["name"])
            for field in SIGNALS:
                data = exact[field]
                for value in (data.items() if isinstance(data, dict) else data):
                    if field == "js":
                        value = value[0]
                    elif isinstance(value, (tuple, list)):
                        value = " = ".join(value)
                    print(f"  {field}: {value}")
            if exact["cookies"]:
                print("  Catalog cookies (the reference proxy does not emit these): "
                      + ", ".join(exact["cookies"]))
            if exact["implies"]:
                print("  Implies: " + ", ".join(exact["implies"]))
            if not any(exact[key] for key in SIGNALS):
                print("  No injectable signals")
            if any(exact[key] for key in ("meta", "scripts", "js", "html")):
                print("  Requires: njs")
            return
        if not matches:
            raise UserError(f"No technologies match {query!r}.")
        items = matches
    for item in items:
        signals = ", ".join(field for field in SIGNALS if item[field]) or "No injectable signals"
        print(f"{item['name']} — {signals}")


def profile(names, expand):
    return {"technologies": resolve_names(name for name in names.split(",") if name.strip()),
            "expand_implies": expand}


def show_change(change):
    print(f"Site: {change.site.label()}")
    if change.profile:
        print("Technologies: " + ", ".join(change.profile["technologies"]))
        for name, value in change.rules.headers:
            print(f"  Response header: {name}: {value}")
        for url in change.rules.urls:
            print(f"  HTML resource URL: {url}")
        for variable in change.rules.globals:
            print(f"  JavaScript global: {variable}")
        for note in change.rules.notes:
            print(f"  {note}")
        for module in change.missing:
            print(f"  Missing module: {module}")
        if change.missing:
            print("Load the listed modules in Nginx and run preview again.")
    if change.files:
        for line in change.diff():
            print(line, end="" if line.endswith("\n") else "\n")
    else:
        print("No configuration changes.")


def confirm(message, yes):
    if yes:
        return True
    if not sys.stdin.isatty():
        raise UserError("Confirmation requires a terminal. Use --yes for automation.")
    return input(f"{message} [y/N] ").strip().casefold() in ("y", "yes")


def show_status(deploy, tree, name, key):
    if deploy.pending.exists():
        print(f"Recovery pending: {deploy.pending}")
    _, records = deploy.records()
    if name or key:
        site = tree.select(name, key)
        records = {site.key: records[site.key]} if site.key in records else {}
    if not records:
        print("No fingerprints installed.")
    for site_key, record in records.items():
        print(record["label"])
        print("  Technologies: " + ", ".join(record["profile"]["technologies"]))
        print(f"  Updated (UTC): {record['updated_at']}")
        for filename, expected in record["hashes"].items():
            if digest(tree.sources.get(Path(filename))) != expected:
                print(f"  Changed outside anti-fingerprint: {filename}")
        js = deploy.directory / f"{site_key}.js"
        if digest(read(js)) != record["artifact"]:
            print(f"  Changed outside anti-fingerprint: {js}")
        if site_key not in {site.key for site in tree.sites}:
            print("  Server block no longer matches the installed record.")


def wizard(tree):
    if not sys.stdin.isatty():
        raise UserError("Interactive setup requires a terminal. Run anti-fingerprint --help for commands.")
    if not tree.sites:
        raise UserError("No HTTP server blocks found.")
    print("Select a site")
    for number, site in enumerate(tree.sites, start=1):
        print(f"  {number}. {site.label()}")
    answer = input("Site number: ").strip()
    if not answer.isdecimal() or not 1 <= int(answer) <= len(tree.sites):
        raise UserError("Enter a listed site number.")
    site = tree.sites[int(answer) - 1]
    print("Select technologies. Type ? to search the catalog.")
    while True:
        names = input("Technology names, separated by commas: ").strip()
        if names != "?":
            try:
                return site, profile(names, False)
            except UserError as exc:
                print(exc)
            continue
        query = input("Search: ").strip()
        try:
            show_catalog(query)
        except UserError as exc:
            print(exc)


def main(argv=None):
    args = parser().parse_args(argv)
    if args.command == "list":
        show_catalog(args.query)
        return 0
    if args.command is None and not sys.stdin.isatty():
        raise UserError("Interactive setup requires a terminal. Run anti-fingerprint --help for commands.")
    if args.command in ("preview", "apply", "rollback") and not (args.site or args.block):
        raise UserError("Choose a website with --site NAME or --block ID.")
    nginx = Nginx(args.config, args.nginx, args.prefix)
    deploy = Deployment(nginx)
    if args.command == "status":
        show_status(deploy, Config(nginx.path), args.site, args.block)
        return 0
    rollback = args.command == "rollback"
    if args.command is None:
        site, selected = wizard(Config(nginx.path))
        name, key = None, site.key
    else:
        name, key = args.site, args.block
        selected = None if rollback else profile(args.tech, args.expand_implies)
    # Resume an interrupted write before reading or presenting an apply preview.
    if args.command != "preview" and deploy.pending.exists():
        with deploy.lock():
            print("Recovered the previous incomplete change.")
    if deploy.pending.exists():
        raise UserError("Recovery pending. Run apply or rollback to restore the previous configuration.")
    change = deploy.prepare(name, key, selected, rollback)
    show_change(change)
    if change.missing:
        return 1
    if args.command == "preview" or not change.files and change.state_before == change.state_after:
        return 0
    message = "Roll back and reload Nginx?" if rollback else "Apply changes and reload Nginx?"
    if not confirm(message, getattr(args, "yes", False)):
        print("Cancelled.")
        return 0
    with deploy.lock():
        deploy.commit(change)
    print("Rollback complete." if rollback else "Fingerprints installed. Nginx reloaded.")
    return 0


def entrypoint():
    try:
        sys.exit(main())
    except (UserError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.", file=sys.stderr)
        sys.exit(130)


if __name__ == "__main__":
    entrypoint()
