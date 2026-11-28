"""Compile the reference payload into Nginx response filters."""

from dataclasses import dataclass
from html.parser import HTMLParser
import json
from pathlib import Path
import re

from .catalog import UserError
from .reference.wrapper import STEALTH_STYLE


@dataclass(frozen=True)
class Rules:
    headers: tuple[tuple[str, str], ...]
    head: str
    body: str
    urls: tuple[str, ...]
    globals: tuple[str, ...]
    notes: tuple[str, ...]

    def javascript(self):
        return (
            f"const head = {json.dumps(self.head)};\n"
            f"const body = {json.dumps(self.body)};\n"
            + Path(__file__).with_name("filter.js").read_text(encoding="utf-8")
        )


class ResourceURLs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.urls = []

    def handle_starttag(self, tag, attrs):
        self.urls.extend(
            value for name, value in attrs
            if value and name in {"src", "href", "data", "srcset"}
        )


def compile_rules(payload):
    headers = []
    notes = []
    for original, value in payload["headers"].items():
        name = original.removesuffix(":")
        if original != name:
            notes.append(f"Corrected malformed header name {original!r} to {name!r}.")
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            raise UserError(f"Invalid response header name in catalog: {original!r}.")
        for entry in (value.splitlines() if isinstance(value, str) else value):
            entry = entry.strip()
            if entry:
                if any(ord(char) < 32 and char != "\t" or ord(char) == 127 for char in entry):
                    raise UserError(f"Invalid value for response header {name}.")
                headers.append((name, entry))
    if any("$" in value for _, value in headers):
        raise UserError("Nginx cannot emit a literal dollar sign in this catalog header.")
    head = ""
    body = ""
    head_parts = payload["meta"] + payload["scripts"]
    body_parts = payload["js"] + payload["html"]
    if head_parts or body_parts:
        head = STEALTH_STYLE + "\n" + "\n".join(head_parts)
        body = "\n".join(body_parts)
    resources = ResourceURLs()
    resources.feed(head + body)
    return Rules(
        tuple(headers), head, body, tuple(dict.fromkeys(resources.urls)),
        tuple(dict.fromkeys(re.findall(r"(?m)^(window\.[\w.$]+) =", body))),
        tuple(notes),
    )
