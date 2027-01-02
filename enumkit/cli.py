"""Command line interface for enumkit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .dirscan import calibrate, probe_paths
from .http_tools import RequestOptions, audit_http
from .net import parse_ports, resolve_host, scan_ports
from .report import envelope, emit, sort_findings
from .scope import Scope, ScopeError
from .subdomains import PassiveLookupError, detect_wildcard, enumerate_subdomains, passive_crt_sh
from .wordlists import DIR_WORDS, SUBDOMAIN_WORDS


class CliError(Exception):
    """User-facing error that maps to exit code 2."""


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--scope-file",
        required=True,
        help="allowlist file (domains, wildcards, IPs or CIDRs); every target must be listed",
    )
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("-o", "--output", help="write the report to this file")
    parser.add_argument("--threads", type=int, default=32, help="worker threads (default: 32)")
    parser.add_argument("--timeout", type=float, default=5.0, help="per-operation timeout in seconds")


def _add_http(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-H",
        "--header",
        action="append",
        default=[],
        metavar="'NAME: VALUE'",
        help="extra request header, repeatable (e.g. the ID header a bug bounty program asks for)",
    )
    parser.add_argument("--user-agent", help="override the default browser User-Agent")
    parser.add_argument("--proxy", help="send HTTP(S) traffic through a proxy, e.g. http://127.0.0.1:8080")
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        help="minimum seconds between requests across all threads (default: 0)",
    )
    parser.add_argument(
        "--no-verify-tls",
        action="store_true",
        help="skip TLS certificate checks (self-signed certs, or an intercepting proxy like Burp)",
    )


def _request_options(args: argparse.Namespace) -> RequestOptions:
    headers: dict[str, str] = {}
    for raw in args.header:
        name, sep, value = raw.partition(":")
        if not sep or not name.strip():
            raise CliError(f"invalid header {raw!r}, expected 'Name: value'")
        headers[name.strip()] = value.strip()
    if args.user_agent:
        headers["User-Agent"] = args.user_agent
    if args.delay < 0:
        raise CliError("--delay cannot be negative")
    return RequestOptions(
        headers=headers,
        proxy=args.proxy or "",
        verify_tls=not args.no_verify_tls,
        delay=args.delay,
    )


def _parse_status_list(raw: str) -> tuple[int, ...]:
    try:
        return tuple(int(part) for part in raw.split(",") if part.strip())
    except ValueError as exc:
        raise CliError(f"invalid status list {raw!r}") from exc


def _read_wordlist(path: str | None) -> list[str] | None:
    if not path:
        return None
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise CliError(f"cannot read wordlist {path}: {exc}") from exc
    words: list[str] = []
    for line in lines:
        cleaned = line.split("#", 1)[0].strip()
        if cleaned:
            words.append(cleaned)
    return words


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="enumkit",
        description="Recon tool for authorized pentests and bug bounty targets.",
    )
    parser.add_argument("--version", action="version", version=f"enumkit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("resolve", help="resolve DNS A/AAAA records")
    p.add_argument("host")
    _add_common(p)

    p = sub.add_parser("subdomains", help="discover subdomains via DNS wordlist and/or crt.sh")
    p.add_argument("domain")
    p.add_argument("--wordlist", help="custom subdomain wordlist (one label per line)")
    p.add_argument("--passive", action="store_true", help="also query crt.sh certificate transparency logs")
    p.add_argument("--no-bruteforce", action="store_true", help="skip wordlist DNS brute force")
    p.add_argument(
        "--no-wildcard-check",
        action="store_true",
        help="keep brute-force hits even if the domain has wildcard DNS",
    )
    _add_common(p)

    p = sub.add_parser("ports", help="TCP connect port scan")
    p.add_argument("host")
    p.add_argument("--ports", default="top", help="ports or ranges, e.g. 80,443,8000-8010 (default: top ports)")
    p.add_argument("--banner", action="store_true", help="attempt a short banner grab on open ports")
    _add_common(p)

    p = sub.add_parser("http", help="HTTP fingerprint and security header/cookie audit")
    p.add_argument("url")
    _add_http(p)
    _add_common(p)

    p = sub.add_parser("dirs", help="bounded web content discovery")
    p.add_argument("url")
    p.add_argument("--wordlist", help="custom path wordlist")
    p.add_argument("--extensions", default="", help="comma-separated suffixes, e.g. .php,.bak")
    p.add_argument("--exclude-status", default="404", help="status codes to hide (default: 404)")
    p.add_argument(
        "--no-calibrate",
        action="store_true",
        help="don't filter responses that look like the site's not-found page",
    )
    _add_http(p)
    _add_common(p)

    return parser


def _envelope(command: str, target: str, findings: list[dict], scope: Scope, extra: dict | None = None) -> dict:
    return envelope(
        command,
        target,
        findings,
        scope_entries=scope.entries,
        version=__version__,
        extra=extra,
    )


def _cmd_resolve(args: argparse.Namespace, scope: Scope) -> dict:
    scope.require_host(args.host)
    addresses = resolve_host(args.host)
    findings = [{"host": args.host, "addresses": addresses, "resolved": bool(addresses)}]
    return _envelope("resolve", args.host, findings, scope)


def _cmd_subdomains(args: argparse.Namespace, scope: Scope) -> dict:
    scope.require_host(args.domain)
    words: list[str] = []
    if not args.no_bruteforce:
        words = _read_wordlist(args.wordlist)
        if words is None:
            words = list(SUBDOMAIN_WORDS)
    warning = None
    passive_fn = None
    if args.passive:
        def passive_fn(domain: str) -> list[str]:
            nonlocal warning
            try:
                return passive_crt_sh(domain, timeout=max(args.timeout, 15.0))
            except PassiveLookupError as exc:
                warning = str(exc)
                return []

    wildcard: list[str] = []
    if words and not args.no_wildcard_check:
        wildcard = detect_wildcard(args.domain)
    findings = enumerate_subdomains(
        args.domain,
        words,
        passive_fn=passive_fn,
        workers=max(1, args.threads),
        wildcard_addresses=wildcard,
    )
    extra: dict = {"passive_used": bool(args.passive), "wildcard_addresses": wildcard}
    if wildcard:
        note = f"wildcard DNS detected ({', '.join(wildcard)}); brute-force hits pointing only there were dropped"
        warning = f"{warning}; {note}" if warning else note
    if warning:
        extra["warning"] = warning
    return _envelope("subdomains", args.domain, findings, scope, extra)


def _cmd_ports(args: argparse.Namespace, scope: Scope) -> dict:
    scope.require_host(args.host)
    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        raise CliError(str(exc)) from exc
    addresses = resolve_host(args.host)
    if not addresses:
        raise CliError(f"could not resolve host {args.host!r}")
    findings = scan_ports(
        addresses[0],
        ports,
        timeout=args.timeout,
        workers=max(1, args.threads),
        grab_banner=args.banner,
    )
    extra = {
        "resolved_addresses": addresses,
        "scanned_ports": len(ports),
        "open_ports": len(findings),
    }
    return _envelope("ports", args.host, findings, scope, extra)


def _cmd_http(args: argparse.Namespace, scope: Scope) -> dict:
    scope.require_url(args.url)
    try:
        result = audit_http(args.url, timeout=args.timeout, options=_request_options(args))
    except RuntimeError as exc:
        raise CliError(str(exc)) from exc
    findings = sort_findings(result["findings"])
    extra = {
        key: result[key]
        for key in ("url", "status", "title", "server", "powered_by", "technologies", "headers", "cookies")
    }
    return _envelope("http", args.url, findings, scope, extra)


def _cmd_dirs(args: argparse.Namespace, scope: Scope) -> dict:
    scope.require_url(args.url)
    words = _read_wordlist(args.wordlist)
    if words is None:
        words = list(DIR_WORDS)
    extensions = tuple(ext.strip() for ext in args.extensions.split(",") if ext.strip())
    options = _request_options(args)
    baselines = [] if args.no_calibrate else calibrate(args.url, timeout=args.timeout, options=options)
    findings = probe_paths(
        args.url,
        words,
        extensions=extensions,
        workers=max(1, args.threads),
        timeout=args.timeout,
        exclude_status=_parse_status_list(args.exclude_status),
        options=options,
        baselines=baselines,
    )
    extra = {"wordlist_entries": len(words), "found": len(findings), "calibration": baselines}
    return _envelope("dirs", args.url, findings, scope, extra)


HANDLERS = {
    "resolve": _cmd_resolve,
    "subdomains": _cmd_subdomains,
    "ports": _cmd_ports,
    "http": _cmd_http,
    "dirs": _cmd_dirs,
}


def _render_resolve(data: dict) -> str:
    lines = [f"enumkit {data['version']} | resolve | scope: {', '.join(data['authorized_scope'])}"]
    row = data["findings"][0]
    if row["addresses"]:
        lines.extend(f"  {address}" for address in row["addresses"])
    else:
        lines.append(f"  {row['host']}: no records found")
    return "\n".join(lines)


def _render_subdomains(data: dict) -> str:
    lines = [
        f"enumkit {data['version']} | subdomains | {data['target']}",
        f"scope: {', '.join(data['authorized_scope'])}",
    ]
    if data.get("warning"):
        lines.append(f"warning: {data['warning']}")
    if not data["findings"]:
        lines.append("no subdomains discovered")
    for item in data["findings"]:
        addresses = ", ".join(item["addresses"]) or "unresolved"
        lines.append(f"  {item['subdomain']:<40} {addresses}")
    return "\n".join(lines)


def _render_ports(data: dict) -> str:
    lines = [
        f"enumkit {data['version']} | ports | {data['target']} ({', '.join(data.get('resolved_addresses', []))})",
        f"scope: {', '.join(data['authorized_scope'])}",
        f"scanned {data.get('scanned_ports', 0)} ports, {data.get('open_ports', 0)} open",
    ]
    for item in data["findings"]:
        line = f"  {item['port']}/tcp  open  {item['service']}"
        if item.get("banner"):
            line += f"  | {item['banner']}"
        lines.append(line)
    return "\n".join(lines)


def _render_http(data: dict) -> str:
    lines = [
        f"enumkit {data['version']} | http | {data.get('url', data['target'])} (HTTP {data.get('status', '?')})",
        f"scope: {', '.join(data['authorized_scope'])}",
    ]
    if data.get("title"):
        lines.append(f"title: {data['title']}")
    if data.get("server") or data.get("powered_by"):
        lines.append(f"server: {data.get('server', '')} | x-powered-by: {data.get('powered_by', '')}")
    if data.get("technologies"):
        lines.append(f"technologies: {', '.join(data['technologies'])}")
    findings = data["findings"]
    lines.append(f"findings: {len(findings)}")
    for item in findings:
        lines.append(f"  [{item['severity']}] {item['id']} - {item['title']}")
        lines.append(f"      evidence: {item['evidence']}")
        lines.append(f"      remediation: {item['remediation']}")
    return "\n".join(lines)


def _render_dirs(data: dict) -> str:
    lines = [
        f"enumkit {data['version']} | dirs | {data['target']}",
        f"scope: {', '.join(data['authorized_scope'])}",
        f"probed {data.get('wordlist_entries', 0)} words, {len(data['findings'])} paths found",
    ]
    soft = sorted({(base["status"], base["size"]) for base in data.get("calibration", []) if base["status"] != 404})
    for status, size in soft:
        lines.append(f"  (filtering look-alikes of the not-found page: HTTP {status}, {size} bytes)")
    for item in data["findings"]:
        line = f"  {item['status']:<4} {item['path']:<30} {item['size']:>6} bytes"
        if item.get("location"):
            line += f"  -> {item['location']}"
        lines.append(line)
    return "\n".join(lines)


RENDERERS = {
    "resolve": _render_resolve,
    "subdomains": _render_subdomains,
    "ports": _render_ports,
    "http": _render_http,
    "dirs": _render_dirs,
}


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        scope = Scope.from_file(args.scope_file)
        data = HANDLERS[args.command](args, scope)
    except (ScopeError, CliError) as exc:
        print(f"enumkit: {exc}", file=sys.stderr)
        return 2
    emit(data, fmt=args.format, output=args.output, text_renderer=RENDERERS[args.command])
    return 0
