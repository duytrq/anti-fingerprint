"""Preview, validate and transact site edits with recovery and per-site history."""

from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import difflib
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import tempfile

from .catalog import stack, UserError
from .nginx import Config, Site
from .render import configure, without_fragments
from .rules import Rules, compile_rules


def read(path):
    try:
        return path.read_bytes().decode("utf-8", "surrogateescape")
    except FileNotFoundError:
        return None


def digest(value):
    return None if value is None else sha256(value.encode("utf-8", "surrogateescape")).hexdigest()


def atomic_write(path, value):
    if path.is_symlink() or path.exists() and path.stat().st_nlink != 1:
        raise UserError(f"Cannot replace a symbolic or hard link at {path}.")
    if value is None:
        path.unlink(missing_ok=True)
    else:
        previous = path.stat() if path.exists() else None
        fd, temp = tempfile.mkstemp(prefix=".anti-fingerprint-", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as handle:
                if previous:
                    if (previous.st_uid, previous.st_gid) != (os.geteuid(), os.getegid()):
                        os.fchown(handle.fileno(), previous.st_uid, previous.st_gid)
                    os.fchmod(handle.fileno(), stat.S_IMODE(previous.st_mode))
                    for name in os.listxattr(path):
                        os.setxattr(fd, name, os.getxattr(path, name))
                handle.write(value.encode("utf-8", "surrogateescape"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, path)
        finally:
            Path(temp).unlink(missing_ok=True)
    directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def json_text(value):
    return json.dumps(value, indent=2) + "\n"


@dataclass
class Change:
    site: Site
    profile: dict | None
    rules: Rules | None
    missing: list
    files: dict
    state_before: str | None
    state_after: str
    observed: dict

    def diff(self):
        for path, (before, after) in self.files.items():
            def lines(text):
                if text is None:
                    return []
                return text.splitlines(keepends=True)

            yield from difflib.unified_diff(
                lines(before), lines(after),
                str(path) if before is not None else "/dev/null",
                str(path) if after is not None else "/dev/null",
            )


class Deployment:
    def __init__(self, nginx):
        self.nginx = nginx
        resolved = nginx.path.resolve()
        self.base = resolved.parent / ".anti-fingerprint"
        self.directory = self.base / sha256(os.fsencode(resolved)).hexdigest()[:16]
        self.state = self.directory / "state.json"
        self.pending = self.directory / "pending.json"

    def _private_directory(self, path, create):
        if create:
            path.mkdir(mode=0o700, exist_ok=True)
        if path.is_symlink():
            raise UserError(f"State directory is a symbolic link: {path}.")
        if path.exists():
            info = path.stat()
            if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.geteuid():
                raise UserError(f"Use the same account that owns the private state directory: {path}.")

    def records(self):
        self._private_directory(self.base, False)
        self._private_directory(self.directory, False)
        source = read(self.state)
        return source, json.loads(source) if source is not None else {}

    @contextmanager
    def lock(self):
        self._private_directory(self.base, True)
        self._private_directory(self.directory, True)
        fd = os.open(self.base / "lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "rb") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            self.recover()
            yield

    def prepare(self, name, key, profile=None, rollback=False):
        tree = Config(self.nginx.path)
        site = tree.select(name, key)
        state_before, records = self.records()
        prior = records.get(site.key, {})
        history = prior.get("history", [])
        if rollback:
            if not prior:
                raise UserError("This site has no changes to roll back.")
            profile = history[-1] if history else None
            history = history[:-1]
        elif prior and profile != prior["profile"]:
            history = [*history, prior["profile"]]

        originals = {}
        cleaned = {}
        for filename, fragments in prior.get("markers", {}).items():
            path = Path(filename)
            if path not in tree.sources:
                raise UserError(f"The managed file is no longer part of this configuration: {path}.")
            originals[path] = tree.sources[path]
            cleaned[path] = without_fragments(originals[path], fragments, path)
        js = self.directory / f"{site.key}.js"
        js_before = read(js)
        if digest(js_before) != prior.get("artifact"):
            raise UserError(f"The managed response filter was edited or already exists: {js}.")
        updated = {}
        artifacts = {}
        markers = {}
        rules = None
        missing = []
        if profile:
            rules = compile_rules(stack(profile["technologies"], profile["expand_implies"]))
            if not rules.headers and not rules.head:
                raise UserError(
                    "This selection has no injectable signals. Choose another technology or use --expand-implies."
                )
            base_tree = Config(self.nginx.path, cleaned)
            base_site = replace(base_tree.sites[tree.sites.index(site)], key=site.key)
            updated, artifacts, markers = configure(base_tree, base_site, rules, self.directory)
            missing = self.nginx.missing_modules(rules, base_tree)

        originals.update({path: tree.sources[path] for path in updated})
        finals = {**cleaned, **updated}
        files = {path: (originals[path], text) for path, text in finals.items()
                 if originals[path] != text}
        js_after = artifacts.get(js)
        if js_before != js_after:
            files[js] = (js_before, js_after)
        if not files and prior and profile == prior["profile"] and not rollback:
            state_after = state_before
        else:
            for record in records.values():
                for filename, expected in record["hashes"].items():
                    path = Path(filename)
                    if path in files and expected == digest(files[path][0]):
                        record["hashes"][filename] = digest(files[path][1])
            if profile:
                records[site.key] = {
                    "label": site.label(),
                    "profile": profile,
                    "history": history,
                    "markers": {str(path): items for path, items in markers.items()},
                    "hashes": {str(path): digest(updated[path]) for path in markers},
                    "artifact": digest(js_after),
                    "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                }
            else:
                del records[site.key]
            state_after = json_text(records)
        return Change(site, profile, rules, missing, files, state_before, state_after,
                      {**tree.sources, js: js_before})

    def _check(self, change):
        current = Config(self.nginx.path)
        if current.sources != {path: value for path, value in change.observed.items()
                               if path.parent != self.directory}:
            raise UserError("Nginx configuration changed after review. Review the new changes.")
        if read(self.state) != change.state_before:
            raise UserError("The site history changed after review. Review the new changes.")
        for path, observed in change.observed.items():
            if read(path) != observed:
                raise UserError(f"The file changed after review: {path}.")
        return current

    def commit(self, change):
        if change.missing:
            raise UserError("Enable required Nginx modules before applying changes.")
        if not change.files and change.state_before == change.state_after:
            return False
        original_tree = self._check(change)
        pid = self.nginx.master(original_tree)
        self.nginx.test()
        self._check(change)
        journal = {
            "files": {str(path): pair for path, pair in change.files.items()},
            "state": change.state_before,
            "reload": False,
        }
        atomic_write(self.pending, json_text(journal))
        try:
            # Create JS before config points to it. Delete it after detaching.
            for path, (before, after) in sorted(
                change.files.items(), key=lambda item: (
                    item[0].parent != self.directory or item[1][1] is None,
                    item[1][1] is None,
                )
            ):
                if read(path) != before:
                    raise UserError(f"The file changed during installation: {path}.")
                atomic_write(path, after)
            self.nginx.test()
            updated_tree = Config(self.nginx.path)
            journal["reload"] = True
            atomic_write(self.pending, json_text(journal))
            self.nginx.reload(pid, updated_tree)
            atomic_write(self.state, change.state_after)
            atomic_write(self.pending, None)
        except BaseException as exc:
            try:
                self.recover()
            except Exception as recovery_error:
                raise UserError(
                    f"Change failed: {exc}\nRecovery is pending: {recovery_error}\n"
                    f"Recovery journal: {self.pending}"
                ) from exc
            raise UserError(f"Change failed and the previous configuration was restored.\n{exc}") from exc
        return True

    def recover(self):
        source = read(self.pending)
        if source is None:
            return
        journal = json.loads(source)
        for filename, (before, after) in journal["files"].items():
            path = Path(filename)
            current = read(path)
            if current != before and current != after:
                raise UserError(f"Recovery cannot overwrite a concurrent edit in {path}.")
        for filename, (before, _) in journal["files"].items():
            path = Path(filename)
            if read(path) != before:
                atomic_write(path, before)
        if journal["reload"]:
            restored = Config(self.nginx.path)
            self.nginx.test()
            self.nginx.reload(self.nginx.master(restored), restored)
        atomic_write(self.state, journal["state"])
        atomic_write(self.pending, None)
