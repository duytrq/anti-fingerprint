"""Generate fingerprints from the pinned Wapparalyser catalog."""

from dataclasses import asdict
from functools import cache
from pathlib import Path

from .reference.engine import WapparalyserEngine
from .reference.loader import load_services
from .reference.normalizer import Normalizer


class UserError(Exception):
    """A configuration or invocation error with a user-facing message."""


SEED = 42
SIGNALS = ("headers", "meta", "scripts", "js", "html")


@cache
def _services():
    return load_services(str(Path(__file__).with_name("reference") / "apps.json"))


def _engine():
    return WapparalyserEngine(_services(), seed=SEED)


@cache
def catalog():
    items = [{"name": item.service, **asdict(item)} for item in _engine().emulate_all()]
    return sorted(items, key=lambda item: item["name"].casefold())


def resolve_names(names):
    by_name = {item["name"].casefold(): item["name"] for item in catalog()}
    selected = []
    for name in names:
        key = name.strip().casefold()
        if key not in by_name:
            raise UserError(f"Unknown technology {name!r}. Search with anti-fingerprint list.")
        selected.append(by_name[key])
    return list(dict.fromkeys(selected))


def stack(names, expand=False):
    names = resolve_names(names)
    if not names:
        raise UserError("Choose at least one technology.")
    try:
        fingerprint = _engine().emulate_stack(names, expand_implies=expand)
    except ValueError as exc:
        raise UserError(str(exc)) from exc
    return Normalizer().normalize(fingerprint)


def describe(name):
    return asdict(_engine().emulate_service(name))
