"""Exact IMPHNEN Hackathon Anti-Judol URL canonicalizer and EntryValidator.

Official rules implemented:
- Valid entry: http or https, NO port, NO username/password, NOT an IP address,
  NOT localhost, maximum 300 characters.
- Duplicate / canonical form:
  - Strip http:// or https://
  - Strip leading www. (case-insensitive)
  - Lowercase domain/host ONLY
  - Strip query string (?...)
  - Strip fragment (#...)
  - Strip trailing slash (/)
  - Preserve non-www subdomains (e.g. blog.tokobudi.id != tokobudi.id)
  - Preserve path CASE-SENSITIVELY (e.g. tokobudi.id/Produk != tokobudi.id/produk)
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_ENTRY_LENGTH = 300

_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


@dataclass(frozen=True)
class CanonicalResult:
    valid: bool
    canonical_key: str = ""
    submit_url: str = ""
    host: str = ""
    path: str = ""
    reason: str = ""


def _is_ip_address(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _is_valid_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        return False
    if _is_ip_address(host):
        return False
    if "." not in host:
        return False
    labels = host.split(".")
    if len(labels[-1]) < 2 or not labels[-1].isalpha():
        return False
    return all(_HOST_LABEL_RE.match(label) is not None for label in labels)


def canonicalize_imphnen(raw_url: str, *, keep_path: bool = True) -> CanonicalResult:
    """Validate and canonicalize a URL using exact IMPHNEN hackathon rules."""
    if not raw_url or not isinstance(raw_url, str):
        return CanonicalResult(valid=False, reason="empty_url")

    text = raw_url.strip()
    if not text or any(ch.isspace() for ch in text):
        return CanonicalResult(valid=False, reason="whitespace_in_url")

    # Prepend https:// if user/source provided bare domain like "tokobudi.id/produk"
    if "://" not in text:
        candidate = f"https://{text}"
    else:
        candidate = text

    try:
        parts = urlsplit(candidate)
    except ValueError:
        return CanonicalResult(valid=False, reason="malformed_url")

    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return CanonicalResult(valid=False, reason=f"invalid_scheme:{scheme}")

    if parts.username is not None or parts.password is not None:
        return CanonicalResult(valid=False, reason="contains_userinfo")

    # Reject explicit ports (including :80 or :443 per "tanpa port" rule)
    if ":" in parts.netloc:
        return CanonicalResult(valid=False, reason="contains_port")

    host = (parts.hostname or "").lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]

    if not _is_valid_hostname(host):
        return CanonicalResult(valid=False, reason="invalid_host_or_ip_or_localhost")

    # Path is preserved CASE-SENSITIVELY, stripping trailing slashes
    path = parts.path if keep_path else ""
    path = path.rstrip("/")
    if path == "/":
        path = ""

    canonical_key = f"{host}{path}"
    submit_url = f"https://{canonical_key}"

    if len(submit_url) > MAX_ENTRY_LENGTH:
        return CanonicalResult(valid=False, reason="exceeds_300_chars")

    return CanonicalResult(
        valid=True,
        canonical_key=canonical_key,
        submit_url=submit_url,
        host=host,
        path=path,
    )


def should_preserve_path(
    host: str,
    shared_hosting_domains: list[str],
    hijack_target_tlds: list[str],
    is_hijacked: bool = False,
) -> bool:
    """Keep path for hijacked sites or shared hosting platforms; use root host for standalone judol domains."""
    if is_hijacked:
        return True
    lower_host = host.lower()
    for shared in shared_hosting_domains:
        if lower_host == shared or lower_host.endswith(f".{shared}"):
            return True
    for tld in hijack_target_tlds:
        if lower_host.endswith(tld):
            return True
    return False
