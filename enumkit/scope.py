"""Scope allowlist enforcement.

Every target touched by enumkit must be present in an explicit scope file.
The scope is deny-by-default: an empty or missing file is rejected, and a
host that does not match is never contacted.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from urllib.parse import urlparse

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class ScopeError(ValueError):
    """Raised when a target is missing from, or rejected by, the allowlist."""


def _valid_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    labels = host.rstrip(".").split(".")
    return all(_LABEL_RE.match(label) for label in labels)


def _host_from_url(value: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ScopeError(f"invalid URL entry: {value!r} (expected http:// or https://)")
    return parsed.hostname


class Scope:
    """Allowlist of domains, wildcards, single IPs and CIDR ranges.

    Entry semantics:
      example.com                  example.com and every subdomain of it
      *.example.com                only subdomains of example.com
      203.0.113.10                 a single IPv4/IPv6 address
      203.0.113.0/24               a CIDR range
      https://app.example.com/x    the hostname extracted from the URL
    """

    def __init__(self, entries: list[str] | None = None):
        self._domains: set[str] = set()
        self._wildcards: set[str] = set()
        self._networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._raw: list[str] = []
        for entry in entries or []:
            self._add(entry)

    @property
    def entries(self) -> list[str]:
        return list(self._raw)

    @property
    def is_empty(self) -> bool:
        return not (self._domains or self._wildcards or self._networks)

    def _add(self, entry: str) -> None:
        value = entry.strip()
        if not value:
            return
        if "://" in value:
            self._raw.append(value)
            self._add_host(_host_from_url(value))
            return

        self._raw.append(value)
        if "/" in value:
            try:
                self._networks.append(ipaddress.ip_network(value, strict=False))
            except ValueError as exc:
                raise ScopeError(f"invalid CIDR entry: {value!r}") from exc
            return

        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            self._add_host(value)
        else:
            self._networks.append(ipaddress.ip_network(ip))

    def _add_host(self, value: str) -> None:
        host = value.strip().lower().rstrip(".")
        if host.startswith("*."):
            base = host[2:]
            if not _valid_hostname(base):
                raise ScopeError(f"invalid wildcard entry: {value!r}")
            self._wildcards.add(base)
            return
        if not _valid_hostname(host):
            raise ScopeError(f"invalid hostname entry: {value!r}")
        self._domains.add(host)

    @classmethod
    def from_file(cls, path: str | Path) -> "Scope":
        file_path = Path(path)
        try:
            text = file_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ScopeError(f"cannot read scope file {file_path}: {exc}") from exc
        entries: list[str] = []
        for line in text.splitlines():
            cleaned = line.split("#", 1)[0].strip()
            if cleaned:
                entries.append(cleaned)
        scope = cls(entries)
        if scope.is_empty:
            raise ScopeError(f"scope file {file_path} contains no entries")
        return scope

    def allows_host(self, host: str) -> bool:
        candidate = (host or "").strip().lower().rstrip(".").strip("[]")
        if not candidate:
            return False
        try:
            ip = ipaddress.ip_address(candidate)
        except ValueError:
            if not _valid_hostname(candidate):
                return False
            if any(candidate == d or candidate.endswith("." + d) for d in self._domains):
                return True
            return any(candidate.endswith("." + d) and candidate != d for d in self._wildcards)
        return any(ip.version == net.version and ip in net for net in self._networks)

    def require_host(self, host: str) -> None:
        if not self.allows_host(host):
            raise ScopeError(
                f"target host {host!r} is not in the authorized scope; "
                "add it explicitly to the scope file only if you are authorized to test it"
            )

    def require_url(self, url: str) -> None:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ScopeError(f"invalid target URL: {url!r} (expected http:// or https://)")
        self.require_host(parsed.hostname)
