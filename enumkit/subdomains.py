"""Subdomain discovery: wordlist DNS brute force and optional crt.sh passive lookup."""

from __future__ import annotations

import json
import urllib.parse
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


def enumerate_subdomains(
    domain: str,
    words: list[str],
    *,
    resolve_fn: Callable[[str], list[str]] = resolve_host,
    passive_fn: Callable[[str], list[str]] | None = None,
    workers: int = 32,
) -> list[dict]:
    """Discover subdomains for *domain*.

    Active candidates come from *words* and only resolved names are reported.
    When *passive_fn* is supplied its results are merged and resolved on a
    best-effort basis (an empty address list simply means unresolved).
    """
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
                if addresses:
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
