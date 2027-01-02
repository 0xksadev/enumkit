"""Bounded web content discovery (directory/file probing)."""

from __future__ import annotations

import uuid
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin

from .http_tools import RequestOptions, http_request
from .wordlists import DIR_WORDS

DEFAULT_EXCLUDED_STATUS = (404,)
# Soft-404 pages often echo the requested path, so allow some size drift.
SIZE_TOLERANCE = 100


def build_candidates(words: list[str], extensions: tuple[str, ...] | list[str] = ()) -> list[str]:
    """Turn wordlist entries into probe paths, optionally adding extensions."""
    candidates: list[str] = []
    seen: set[str] = set()
    for raw_word in words:
        word = raw_word.strip().lstrip("/")
        if not word or word.startswith("#"):
            continue
        variants = [word]
        if extensions and "." not in word.rsplit("/", 1)[-1]:
            for ext in extensions:
                clean_ext = ext if ext.startswith(".") else "." + ext
                variants.append(f"{word}{clean_ext}")
        for variant in variants:
            if variant not in seen:
                seen.add(variant)
                candidates.append(variant)
    return candidates


def _fetch(url: str, path: str, timeout: float, options: RequestOptions | None) -> dict | None:
    try:
        response = http_request(
            url, timeout=timeout, follow_redirects=False, max_body=65_536, options=options
        )
    except RuntimeError:
        return None
    headers = {key.lower(): value for key, value in response["headers"]}
    return {
        "path": "/" + path,
        "url": url,
        "status": response["status"],
        "size": len(response["body"]),
        "location": headers.get("location", "").replace(path, "{path}"),
    }


def calibrate(
    base_url: str, *, timeout: float = 5.0, options: RequestOptions | None = None
) -> list[dict]:
    """Request a few paths that should not exist and return how the server answers.

    Many real sites answer unknown paths with 200, 403 or a redirect to a login
    page instead of 404. Those answers are used to filter look-alike results.
    """
    base = base_url if base_url.endswith("/") else base_url + "/"
    baselines: list[dict] = []
    for suffix in ("", ".php", "/"):
        path = uuid.uuid4().hex + suffix
        item = _fetch(urljoin(base, path), path, timeout, options)
        if item and item["status"]:
            baselines.append({key: item[key] for key in ("status", "size", "location")})
    return baselines


def _matches_baseline(item: dict, baselines: list[dict]) -> bool:
    for base in baselines:
        if item["status"] != base["status"]:
            continue
        if 300 <= item["status"] < 400:
            if item["location"] == base["location"]:
                return True
        elif abs(item["size"] - base["size"]) <= SIZE_TOLERANCE:
            return True
    return False


def probe_paths(
    base_url: str,
    words: list[str] | None = None,
    *,
    extensions: tuple[str, ...] | list[str] = (),
    workers: int = 32,
    timeout: float = 5.0,
    exclude_status: tuple[int, ...] = DEFAULT_EXCLUDED_STATUS,
    options: RequestOptions | None = None,
    baselines: list[dict] | None = None,
) -> list[dict]:
    """Request each candidate path once and return non-404/5xx responses.

    Redirects are not followed so that 3xx responses reveal the Location header.
    Responses that look like the *baselines* from calibrate() are dropped.
    """
    base = base_url if base_url.endswith("/") else base_url + "/"
    candidates = build_candidates(list(words) if words is not None else list(DIR_WORDS), extensions)
    if not candidates:
        return []
    workers = max(1, min(workers, len(candidates)))
    baselines = baselines or []
    found: list[dict] = []

    def probe(path: str) -> dict | None:
        item = _fetch(urljoin(base, path), path, timeout, options)
        if item is None:
            return None
        status = item["status"]
        if status == 0 or status in exclude_status or status >= 500:
            return None
        if _matches_baseline(item, baselines):
            return None
        item["location"] = item["location"].replace("{path}", path)
        return item

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for item in pool.map(probe, candidates):
            if item:
                found.append(item)
    found.sort(key=lambda item: (item["path"], item["status"]))
    return found
