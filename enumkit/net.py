"""DNS resolution and bounded TCP connect port scanning."""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor

from .wordlists import SERVICE_NAMES, TOP_PORTS


def resolve_host(host: str) -> list[str]:
    """Return unique IP addresses for *host*, sorted for deterministic output."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, OSError):
        return []
    return sorted({info[4][0] for info in infos})


def parse_ports(spec: str) -> list[int]:
    """Parse 'top', '80,443' or '8000-8010' into a sorted list of ports."""
    if not spec or spec.strip().lower() in ("top", "default"):
        return list(TOP_PORTS)
    ports: set[int] = set()
    for part in spec.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            start_s, _, end_s = token.partition("-")
            try:
                start, end = int(start_s), int(end_s)
            except ValueError as exc:
                raise ValueError(f"invalid port range: {token!r}") from exc
            if start > end or start < 1 or end > 65535:
                raise ValueError(f"port range out of bounds: {token!r}")
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(token)
            except ValueError as exc:
                raise ValueError(f"invalid port: {token!r}") from exc
            if not 1 <= port <= 65535:
                raise ValueError(f"port out of bounds: {token!r}")
            ports.add(port)
    if not ports:
        raise ValueError("no ports specified")
    return sorted(ports)


def _read_banner(sock: socket.socket, host: str, port: int, timeout: float) -> str | None:
    sock.settimeout(min(timeout, 1.0))
    data = b""
    try:
        data = sock.recv(256)
    except OSError:
        data = b""
    if not data and port in (80, 443, 8000, 8080, 8081, 8443, 8888):
        try:
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii", "ignore"))
            data = sock.recv(256)
        except OSError:
            data = b""
    text = data.decode("utf-8", "replace").replace("\r", " ").replace("\n", " ").strip()
    return text[:160] or None


def _probe_port(host: str, port: int, timeout: float, grab_banner: bool) -> dict | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            result: dict = {
                "port": port,
                "service": SERVICE_NAMES.get(port, "unknown"),
                "state": "open",
            }
            if grab_banner:
                banner = _read_banner(sock, host, port, timeout)
                if banner:
                    result["banner"] = banner
            return result
    except OSError:
        return None


def scan_ports(
    host: str,
    ports: list[int],
    *,
    timeout: float = 1.0,
    workers: int = 64,
    grab_banner: bool = False,
) -> list[dict]:
    """TCP connect scan. Returns only open ports, sorted by port number."""
    if not ports:
        return []
    workers = max(1, min(workers, len(ports)))
    results: list[dict] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_probe_port, host, port, timeout, grab_banner) for port in ports]
        for future in futures:
            item = future.result()
            if item:
                results.append(item)
    results.sort(key=lambda item: item["port"])
    return results
