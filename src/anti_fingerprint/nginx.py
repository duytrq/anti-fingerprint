"""Read Nginx configuration with source offsets and control a local instance."""

from collections import Counter
from dataclasses import dataclass
import glob
from hashlib import sha256
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import time

from .catalog import UserError


@dataclass(frozen=True)
class Node:
    args: tuple[str, ...]
    path: Path
    start: int
    end: int
    children: tuple["Node", ...] | None = None
    close: int | None = None

    @property
    def name(self):
        return self.args[0]


def tokens(source):
    """Yield Nginx words and unquoted delimiters without normalizing the file."""
    pattern = re.compile(
        r"""\s+|#[^\n]*|[{};]|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|"""
        r"""(?:\\.|\$\{[^}]*\}|[^\s{};'"\\])+""", re.S,
    )
    offset = 0
    while offset < len(source):
        match = pattern.match(source, offset)
        if not match:
            raise UserError(f"Unsupported Nginx syntax at offset {offset}.")
        raw = match.group()
        if not raw.isspace() and not raw.startswith("#"):
            value = raw[1:-1] if raw.startswith(("'", '"')) else raw
            value = re.sub(r"""\\(["'\\trn])""",
                           lambda m: {"t": "\t", "r": "\r", "n": "\n"}.get(m[1], m[1]), value)
            yield raw, value, match.start(), match.end()
        offset = match.end()


def parse(source, path):
    stream = iter(tokens(source))

    def block(nested=False):
        result = []
        words = []
        start = 0
        for raw, value, left, right in stream:
            if raw == "}":
                if words or not nested:
                    raise UserError(f"Unexpected closing brace in {path}.")
                return tuple(result), left, right
            if raw in ("{", ";"):
                if not words:
                    raise UserError(f"Empty directive in {path}.")
                if raw == "{":
                    children, close, right = block(True)
                else:
                    children = close = None
                result.append(Node(tuple(words), path, start, right, children, close))
                words.clear()
            else:
                if not words:
                    start = left
                words.append(value)
        if nested or words:
            raise UserError(f"Unterminated directive or block in {path}.")
        return tuple(result), None, None

    return block()[0]


@dataclass(frozen=True)
class Site:
    node: Node
    http: Node
    names: tuple[str, ...]
    listen: tuple[str, ...]
    key: str

    def label(self):
        names = " ".join(self.names) or "(default)"
        return f"{names} [{', '.join(self.listen)}] — {self.node.path} [--block {self.key}]"


class Config:
    def __init__(self, path, overlay=None):
        self.path = Path(os.path.abspath(path))
        self.overlay = overlay or {}
        self.sources = {}
        self.trees = {}
        self.references = Counter()
        self.root = self._read(self.path)
        sites = []
        identities = Counter()
        for http in self.directives(self.root):
            if http.name != "http" or http.children is None:
                continue
            for node in self.directives(http.children):
                if node.name != "server" or node.children is None:
                    continue
                children = self.directives(node.children)
                names = tuple(arg for item in children if item.name == "server_name"
                              for arg in item.args[1:])
                listen = tuple(" ".join(item.args[1:]) for item in children if item.name == "listen")
                listen = listen or ("80 (implicit)",)
                identity = (str(node.path), names, listen)
                identities[identity] += 1
                key = self._installed_key(node) or sha256(
                    repr((identity, identities[identity])).encode("utf-8", "surrogateescape")
                ).hexdigest()[:16]
                sites.append(Site(node, http, names, listen, key))
                self._visit_locations(children)
        self.sites = tuple(sites)

    def _installed_key(self, node):
        # Search comments in this scope, excluding nested blocks and quoted
        # directive arguments. The marker survives server_name/listen edits.
        source = self.sources[node.path]
        start = node.start
        identifiers = set()
        for stop, resume in [(item.start, item.end) for item in node.children] + [
            (node.close, node.end)
        ]:
            identifiers.update(re.findall(
                r"(?m)^\s*# BEGIN anti-fingerprint ([a-f0-9]{16}) \d+\s*$",
                source[start:stop],
            ))
            start = resume
        if len(identifiers) > 1:
            raise UserError(f"Multiple managed site IDs in one server block in {node.path}.")
        return next(iter(identifiers), None)

    def _read(self, path):
        path = path.resolve(strict=False)
        if path not in self.trees:
            source = self.overlay.get(path)
            if source is None:
                source = path.read_bytes().decode("utf-8", errors="surrogateescape")
            self.sources[path] = source
            self.trees[path] = parse(source, path)
        return self.trees[path]

    def directives(self, children, chain=()):
        output = []
        for node in children:
            if node.name != "include" or node.children is not None:
                output.append(node)
                continue
            if len(node.args) != 2:
                raise UserError(f"Invalid include directive in {node.path}.")
            pattern = self.path.parent / node.args[1]
            paths = sorted(glob.glob(str(pattern))) if glob.has_magic(str(pattern)) else [pattern]
            for path in paths:
                path = Path(path).resolve()
                if path in chain or path == self.path.resolve():
                    raise UserError(f"Recursive include involving {path}.")
                output.extend(self.directives(self._read(path), (*chain, path)))
        return tuple(output)

    def _visit_locations(self, children):
        for node in children:
            if node.children is not None and node.name in ("location", "if", "limit_except"):
                self.references[(node.path, node.start)] += 1
                self._visit_locations(self.directives(node.children))

    def select(self, name=None, key=None):
        def matches(site):
            return any(n.lower().rstrip(".") == name.lower().rstrip(".") for n in site.names)

        candidates = [site for site in self.sites
                      if (not key or site.key == key) and (not name or matches(site))]
        if not candidates:
            raise UserError("No matching HTTP server block. Check --site, --block and --config.")
        if len(candidates) > 1:
            choices = "\n".join(site.label() for site in candidates)
            raise UserError(f"Select one server block with --block.\n{choices}")
        chosen = candidates[0]
        if sum(site.node == chosen.node for site in self.sites) > 1:
            raise UserError("This server block is included more than once. Give each site its own block.")
        if sum(site.key == chosen.key for site in self.sites) > 1:
            raise UserError("This managed site ID occurs in multiple server blocks.")
        return chosen


class Nginx:
    def __init__(self, config=None, binary="nginx", prefix=None):
        self.binary = shutil.which(binary)
        if not self.binary:
            raise UserError(f"Nginx executable {binary!r} was not found.")
        version = self.run(["-V"])
        arguments = version.partition("configure arguments:")[2]
        options = [part.split("=", 1) for part in shlex.split(arguments) if "=" in part]
        self.options = dict(options)
        self.static_modules = "\n".join(value for key, value in options if key == "--add-module")
        self.prefix = Path(os.path.abspath(prefix or self.options.get("--prefix", "/usr/local/nginx")))
        self.default_prefix = Path(self.options.get("--prefix", "/usr/local/nginx"))
        self.path = self.prefix / (config or self.options.get("--conf-path", "conf/nginx.conf"))
        if config:
            self.path = Path(os.path.abspath(config))
        self.arguments = ["-p", str(self.prefix), "-c", str(self.path)]

    def run(self, arguments):
        result = subprocess.run(
            [self.binary, *arguments], capture_output=True, text=True,
            errors="replace", timeout=20, env={**os.environ, "LC_ALL": "C"},
        )
        output = result.stdout + result.stderr
        if result.returncode:
            raise UserError(output.strip() or f"Nginx exited with status {result.returncode}.")
        return output

    def test(self):
        self.run([*self.arguments, "-t"])

    def missing_modules(self, rules, tree):
        loaded = "\n".join(node.args[1] for node in tree.directives(tree.root)
                           if node.name == "load_module" and len(node.args) == 2)
        missing = []
        modules = loaded + "\n" + self.static_modules
        if rules.head and not re.search(r"(?:\bnjs\b|ngx_http_js_module)", modules):
            missing.append("njs (ngx_http_js_module, with js_body_filter and Buffer support)")
        return missing

    def master(self, tree):
        root = tree.directives(tree.root)
        pid_path = next((node.args[1] for node in root if node.name == "pid"),
                        self.options.get("--pid-path", "logs/nginx.pid"))
        path = self.prefix / pid_path
        try:
            pid = int(path.read_text().strip())
            if pid < 1:
                raise ValueError
            proc = Path("/proc") / str(pid)
            cmdline = (proc / "cmdline").read_bytes().split(b"\0", 1)[0]
            if not cmdline.startswith(b"nginx: master process ") or not os.path.samefile(
                proc / "exe", self.binary
            ):
                raise ValueError
            title = os.fsdecode(cmdline)
            def option(flag):
                match = re.search(rf"\s-{flag}\s+(.+?)(?=\s+-[A-Za-z](?:\s|$)|$)", title)
                return match[1] if match else None

            running_prefix = Path(option("p") or self.default_prefix)
            running_config = running_prefix / (option("c") or self.options.get(
                "--conf-path", "conf/nginx.conf"
            ))
            if (not running_prefix.is_absolute() or running_prefix.resolve() != self.prefix.resolve()
                    or running_config.resolve() != self.path.resolve()):
                raise ValueError
            return pid
        except (OSError, ValueError) as exc:
            raise UserError(f"No accessible Nginx master for {self.path} at PID file {path}.") from exc

    @staticmethod
    def workers(pid):
        proc = Path("/proc")
        children = proc / str(pid) / "task" / str(pid) / "children"
        workers = set()
        for child in children.read_text().split():
            try:
                title = (proc / child / "cmdline").read_bytes().split(b"\0", 1)[0].rstrip()
            except FileNotFoundError:
                continue
            if title == b"nginx: worker process":
                workers.add(child)
        return workers

    def reload(self, pid, tree):
        if self.master(tree) != pid:
            raise UserError("The Nginx master changed during the transaction.")
        previous = self.workers(pid)
        self.run([*self.arguments, "-s", "reload"])
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            current = self.workers(pid)
            if current and current.isdisjoint(previous):
                return
            time.sleep(0.05)
        raise UserError("Nginx did not start a new worker generation after reload.")
