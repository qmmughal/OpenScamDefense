"""Offline domain parsing, Public Suffix List handling, IDNA normalization, and IPv4/IPv6 checks."""

from __future__ import annotations

import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Optional, Set, Tuple
from urllib.parse import urlparse

import idna

from openscamdefense.core.rule_engine import _default_rules_root, load_brand_bundle
from openscamdefense.core.security import classify_ip_host, refang_url


def _detect_scripts(value: str) -> Set[str]:
    scripts: Set[str] = set()
    for ch in value:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        for script_name in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "ARABIC", "HEBREW", "HAN", "HIRAGANA", "KATAKANA", "DEVANAGARI"):
            if script_name in name:
                scripts.add(script_name)
                break
        else:
            scripts.add("OTHER")
    return scripts


class OfflinePublicSuffixList:
    """Zero-network Public Suffix List matcher supporting multi-label, wildcard, and exception rules."""

    def __init__(self, suffixes: Iterable[str] = ()) -> None:
        self.exact: Set[str] = set()
        self.wildcards: Set[str] = set()
        self.exceptions: Set[str] = set()
        for raw in suffixes:
            entry = raw.strip().lower().strip(".")
            if not entry or entry.startswith("//"):
                continue
            if entry.startswith("!"):
                self.exceptions.add(entry[1:])
            elif entry.startswith("*."):
                self.wildcards.add(entry[2:])
            else:
                self.exact.add(entry)

    @classmethod
    def from_default(cls, rules_root: Optional[Path] = None) -> "OfflinePublicSuffixList":
        root = rules_root or _default_rules_root()
        data = json.loads((root / "common" / "public_suffix_subset.json").read_text(encoding="utf-8"))
        return cls(data.get("multi_label_suffixes", []))

    def extract_registrable(self, host: str) -> Tuple[str, str, str]:
        """Return (registrable_domain, public_suffix, subdomain) for a normalized domain."""
        clean = host.lower().strip(".")
        if not clean:
            return ("", "", "")
        labels = [p for p in clean.split(".") if p]
        if len(labels) == 1:
            return (clean, clean, "")

        # Check longest matching exception/wildcard/exact suffix rule
        suffix_len = 1
        for i in range(len(labels)):
            cand = ".".join(labels[i:])
            if cand in self.exceptions:
                suffix_len = max(1, len(labels) - i - 1)
                break
            if cand in self.exact:
                suffix_len = len(labels) - i
                break
            if i + 1 < len(labels) and ".".join(labels[i + 1 :]) in self.wildcards:
                suffix_len = len(labels) - i
                break

        if suffix_len >= len(labels):
            suffix_len = len(labels) - 1

        reg_labels = labels[-(suffix_len + 1) :]
        pub_suffix = ".".join(labels[-suffix_len:])
        registrable = ".".join(reg_labels)
        subdomain = ".".join(labels[: -(suffix_len + 1)])
        return (registrable, pub_suffix, subdomain)


@dataclass(frozen=True)
class ParsedDomainInfo:
    """Normalized offline representation of a URL host."""

    cleaned_url: str
    scheme: str
    raw_host: str
    ascii_host: str
    unicode_host: str
    registrable_domain: str
    public_suffix: str
    subdomain: str
    tld: str
    port: Optional[int]
    path: str
    is_ip: bool
    ip_info: Dict[str, object]
    is_idn: bool
    has_punycode: bool
    idn_error: Optional[str]
    scripts: Tuple[str, ...]
    has_mixed_scripts: bool
    skeleton: str


_PSL_CACHE: Optional[OfflinePublicSuffixList] = None
_BRAND_CACHE: Optional[Dict[str, object]] = None


def _get_psl() -> OfflinePublicSuffixList:
    global _PSL_CACHE
    if _PSL_CACHE is None:
        _PSL_CACHE = OfflinePublicSuffixList.from_default()
    return _PSL_CACHE


def _get_brand_bundle() -> Dict[str, object]:
    global _BRAND_CACHE
    if _BRAND_CACHE is None:
        _BRAND_CACHE = load_brand_bundle()
    return _BRAND_CACHE


def skeleton_ascii(value: str) -> str:
    """Fold NFKD combining marks, Unicode confusables, and leetspeak digits to an ASCII skeleton."""
    bundle = _get_brand_bundle()
    confusables: Dict[str, str] = bundle.get("confusable_map", {})  # type: ignore[assignment]
    leet_raw: Dict[str, str] = bundle.get("leet_map", {})  # type: ignore[assignment]
    leet_trans = str.maketrans(leet_raw)
    normalized = "".join(
        ch for ch in unicodedata.normalize("NFKD", value) if unicodedata.category(ch) != "Mn"
    )
    folded = "".join(confusables.get(ch, ch).lower() for ch in normalized)
    skeleton = folded.translate(leet_trans)
    return skeleton.replace("rn", "m").replace("vv", "w")


def normalize_ip_or_mapped(host: str) -> Dict[str, object]:
    """Classify IPv4, IPv6, IPv4-mapped IPv6 (::ffff:...), and integer/hex IPv4 forms."""
    stripped = host.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(stripped)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            mapped = ip_obj.ipv4_mapped
            is_non_public = (
                mapped.is_private
                or mapped.is_loopback
                or mapped.is_link_local
                or mapped.is_reserved
                or mapped.is_multicast
                or mapped.is_unspecified
            )
            return {
                "is_ip": True,
                "is_private_or_reserved": is_non_public,
                "is_link_local_metadata": str(mapped) == "169.254.169.254",
                "version": 6,
                "canonical": str(ip_obj),
            }
    except ValueError:
        pass
    return classify_ip_host(host)


def normalize_and_parse_url(raw_url: str, psl: Optional[OfflinePublicSuffixList] = None) -> ParsedDomainInfo:
    """Parse a URL offline with IDNA 2008 normalization, PSL splitting, and script analysis."""
    url = refang_url(raw_url)
    has_explicit_scheme = "://" in url or url.lower().startswith(("javascript:", "data:", "vbscript:", "file:"))
    parse_target = url if has_explicit_scheme else f"https://{url}"
    parsed = urlparse(parse_target)
    scheme = (parsed.scheme or "").lower()
    raw_host = (parsed.hostname or "").strip(".").lower()

    if not raw_host:
        return ParsedDomainInfo(
            cleaned_url=url,
            scheme=scheme,
            raw_host="",
            ascii_host="",
            unicode_host="",
            registrable_domain="",
            public_suffix="",
            subdomain="",
            tld="",
            port=parsed.port if parsed.netloc else None,
            path=parsed.path,
            is_ip=False,
            ip_info={"is_ip": False},
            is_idn=False,
            has_punycode=False,
            idn_error=None,
            scripts=(),
            has_mixed_scripts=False,
            skeleton="",
        )

    ip_info = normalize_ip_or_mapped(raw_host)
    if ip_info.get("is_ip"):
        return ParsedDomainInfo(
            cleaned_url=url,
            scheme=scheme,
            raw_host=raw_host,
            ascii_host=raw_host,
            unicode_host=raw_host,
            registrable_domain=raw_host,
            public_suffix="",
            subdomain="",
            tld="",
            port=parsed.port if parsed.netloc else None,
            path=parsed.path,
            is_ip=True,
            ip_info=ip_info,
            is_idn=False,
            has_punycode=False,
            idn_error=None,
            scripts=(),
            has_mixed_scripts=False,
            skeleton=raw_host,
        )

    has_punycode = "xn--" in raw_host
    unicode_host = raw_host
    ascii_host = raw_host
    idn_error: Optional[str] = None

    if has_punycode:
        try:
            unicode_host = idna.decode(raw_host)
        except idna.IDNAError as exc:
            idn_error = str(exc)
    elif any(ord(ch) > 127 for ch in raw_host):
        try:
            ascii_host = idna.encode(raw_host, uts46=True).decode("ascii")
            unicode_host = unicodedata.normalize("NFC", raw_host)
        except idna.IDNAError as exc:
            idn_error = str(exc)

    active_psl = psl or _get_psl()
    registrable, pub_suffix, subdomain = active_psl.extract_registrable(unicode_host)
    labels = [lbl for lbl in unicode_host.split(".") if lbl]
    tld = labels[-1] if labels else ""

    scripts = _detect_scripts(unicode_host)
    # Mixed scripts checking per-label OR across registrable domain excludes harmless ASCII public suffixes like '.de'/'.com'
    reg_body = registrable[: -(len(pub_suffix) + 1)] if pub_suffix and registrable.endswith("." + pub_suffix) else registrable
    reg_scripts = _detect_scripts(reg_body)
    label_mixed = any(len(_detect_scripts(lbl)) > 1 for lbl in labels)
    has_mixed_scripts = label_mixed or len(reg_scripts) > 1

    is_idn = has_punycode or any(ord(ch) > 127 for ch in unicode_host)

    return ParsedDomainInfo(
        cleaned_url=url,
        scheme=scheme,
        raw_host=raw_host,
        ascii_host=ascii_host,
        unicode_host=unicode_host,
        registrable_domain=registrable,
        public_suffix=pub_suffix,
        subdomain=subdomain,
        tld=tld,
        port=parsed.port if parsed.netloc else None,
        path=parsed.path,
        is_ip=False,
        ip_info=ip_info,
        is_idn=is_idn,
        has_punycode=has_punycode,
        idn_error=idn_error,
        scripts=tuple(sorted(scripts)),
        has_mixed_scripts=has_mixed_scripts,
        skeleton=skeleton_ascii(unicode_host),
    )
