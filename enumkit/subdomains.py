"""Subdomain discovery: wordlist DNS brute force and optional crt.sh passive lookup."""

from __future__ import annotations

import json
import urllib.parse
import uuid
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from .net import resolve_host
from .wordlists import BROWSER_UA


class PassiveLookupError(RuntimeError):
    """Raised when the certificate transparency lookup fails."""


def passive_crt_sh(domain: str, timeout: float = 20.0) -> list[str]:
    """Return hostnames for *domain* found in crt.sh certificate transparency logs."""
    query = urllib.parse.quote(f"%.{domain}")
    url = f"https://crt.sh/?q={query}&output=json"
    request = urllib.request.Request(
        url, headers={"User-Agent": BROWSER_UA, "Accept": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001 - surfaced to the CLI as a clean warning
        raise PassiveLookupError(f"crt.sh lookup failed: {exc}") from exc

    names: set[str] = set()
    for row in payload:
        value = str(row.get("name_value", ""))
        for line in value.splitlines():
            name = line.strip().lower().lstrip("*.").rstrip(".")
            if name == domain or name.endswith("." + domain):
                names.add(name)
    return sorted(names)


def detect_wildcard(
    domain: str, *, resolve_fn: Callable[[str], list[str]] = resolve_host
) -> list[str]:
    """Return the addresses a random label resolves to (empty if no wildcard DNS)."""
    domain = domain.strip().lower().rstrip(".")
    addresses: set[str] = set()
    for _ in range(2):
        addresses.update(resolve_fn(f"{uuid.uuid4().hex[:16]}.{domain}"))
    return sorted(addresses)


def enumerate_subdomains(
    domain: str,
    words: list[str],
    *,
    resolve_fn: Callable[[str], list[str]] = resolve_host,
    passive_fn: Callable[[str], list[str]] | None = None,
    workers: int = 32,
    wildcard_addresses: list[str] | None = None,
) -> list[dict]:
    """Discover subdomains for *domain*.

    Active candidates come from *words* and only resolved names are reported.
    Brute-forced names that only resolve to *wildcard_addresses* are dropped.
    When *passive_fn* is supplied its results are merged and resolved on a
    best-effort basis (an empty address list simply means unresolved).
    """
    wildcard = set(wildcard_addresses or ())
    domain = domain.strip().lower().rstrip(".")
    candidates = sorted(
        {f"{word.strip().lower()}.{domain}" for word in words if word.strip()}
    )
    discovered: dict[str, list[str]] = {}

    def resolve_candidate(name: str) -> tuple[str, list[str]]:
        return name, resolve_fn(name)

    if candidates:
        workers = max(1, min(workers, len(candidates)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for name, addresses in pool.map(resolve_candidate, candidates):
                if addresses and not (wildcard and set(addresses) <= wildcard):
                    discovered[name] = addresses

    if passive_fn is not None:
        for raw_name in passive_fn(domain):
            name = raw_name.strip().lower().lstrip("*.").rstrip(".")
            if not name or not (name == domain or name.endswith("." + domain)):
                continue
            if name not in discovered:
                discovered[name] = resolve_fn(name)

    return [
        {"subdomain": name, "addresses": addresses}
        for name, addresses in sorted(discovered.items())
    ]
