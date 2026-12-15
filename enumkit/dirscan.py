"""Bounded web content discovery (directory/file probing)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin

from .http_tools import http_request
from .wordlists import DIR_WORDS

DEFAULT_EXCLUDED_STATUS = (404,)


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


def probe_paths(
    base_url: str,
    words: list[str] | None = None,
    *,
    extensions: tuple[str, ...] | list[str] = (),
    workers: int = 32,
    timeout: float = 5.0,
    exclude_status: tuple[int, ...] = DEFAULT_EXCLUDED_STATUS,
) -> list[dict]:
    """Request each candidate path once and return non-404/5xx responses.

    Redirects are not followed so that 3xx responses reveal the Location header.
    """
    base = base_url if base_url.endswith("/") else base_url + "/"
    candidates = build_candidates(list(words) if words is not None else list(DIR_WORDS), extensions)
    if not candidates:
        return []
    workers = max(1, min(workers, len(candidates)))
    found: list[dict] = []

    def probe(path: str) -> dict | None:
        url = urljoin(base, path)
        try:
            response = http_request(
                url, timeout=timeout, follow_redirects=False, max_body=4096
            )
        except RuntimeError:
            return None
        status = response["status"]
        if status == 0 or status in exclude_status or status >= 500:
            return None
        headers = {key.lower(): value for key, value in response["headers"]}
        return {
            "path": "/" + path,
            "url": url,
            "status": status,
            "size": len(response["body"]),
            "location": headers.get("location", ""),
        }

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for item in pool.map(probe, candidates):
            if item:
                found.append(item)
    found.sort(key=lambda item: (item["path"], item["status"]))
    return found
