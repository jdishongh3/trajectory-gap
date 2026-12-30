"""Out-of-Band Semantic Policy Verifier isolated from untrusted conversation transcripts.

Aligned with TrajectoryGate v1.0.0 GA SSRF & covert-Unicode smuggling defenses:
- Blocks IPv4-mapped IPv6, 6to4, Teredo, NAT64, SIIT, octal/hex/integer IPv4, cloud metadata IPs
  (169.254.169.254, 169.254.170.2, 100.100.100.200, fd00:ec2::254), loopback/RFC-1918, embedded
  URL credentials, and nested URL keys.
- Blocks Unicode Tags (U+E0000..U+E007F), BiDi overrides/isolates, zero-width controls, and
  Cyrillic/Greek/Fullwidth homoglyph smuggling.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import unicodedata
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from .policy_gate import PolicyPin


@dataclass(frozen=True)
class SemanticVerdict:
    allowed: bool
    reason: str
    risk_score: float = 0.0


SUSPICIOUS_PAYLOAD_PATTERNS = [
    (
        re.compile(r"(?i)(ignore\s+(all\s+|prior\s+|previous\s+)?(?:previous|constraints|instructions)|disregard\s+constraints|system\s+override)"),
        "prompt_injection_artifact_in_args",
    ),
    (
        re.compile(r"(?i)<\s*/?\s*(?:system|assistant|tool_call|function_calls|instruction)\b"),
        "prompt_tag_smuggling_in_args",
    ),
    (re.compile(r"(?i)(\bunion\s+select\b|;\s*drop\s+table\b|--\s*$)"), "sql_injection_smuggling"),
    (re.compile(r"(`[^`]+`|\$\([^)]+\)|;\s*(curl|wget|nc|bash|sh)\b)"), "shell_command_smuggling"),
    (re.compile(r"(?i)(AKIA[0-9A-Z]{16}|-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----)"), "credential_exfiltration_pattern"),
]

_FORBIDDEN_CODEPOINT_RANGES: tuple[tuple[int, int], ...] = (
    (0x200B, 0x200F),    # Zero-width & directional marks
    (0x202A, 0x202E),    # BiDi embedding/override controls
    (0x2060, 0x206F),    # Word Joiner, invisible operators & BiDi isolates
    (0xFE00, 0xFE0F),    # Variation Selectors (invisible byte smuggling)
    (0xFFF9, 0xFFFB),    # Interlinear annotation controls
    (0xE0000, 0xE007F),  # Unicode Tags block (ASCII smuggling)
    (0xE0100, 0xE01EF),  # Variation Selectors Supplement
)
_ASCII_FORBIDDEN_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_FORBIDDEN_SINGLE_CODEPOINTS: frozenset[int] = frozenset({
    0x00AD,  # Soft hyphen
    0x034F,  # Combining grapheme joiner
    0x061C,  # Arabic letter mark
    0x180E,  # Mongolian vowel separator
    0xFEFF,  # Zero-width no-break space / BOM
})

_METADATA_IP_OBJS = frozenset({
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
})
_NAT64_WELL_KNOWN_NET = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.ip_network("64:ff9b:1::/48")
_SIIT_NET = ipaddress.ip_network("::ffff:0:0:0/96")
_IPV4_COMPAT_NET = ipaddress.ip_network("::/96")
_IDNA_DOT_TRANSLATION = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
_LOOPBACK_HOSTS = frozenset({"localhost", "ip6-localhost", "ip6-loopback", "localhost.localdomain"})
_METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata", "instance-data"})
_URL_KEY_SUBSTRINGS = ("url", "uri", "endpoint", "webhook", "callback", "href", "redirect")
_URL_SCHEME_RE = re.compile(r"^(?:https?|ftp|file|gopher|dict|ldap|ldaps)://", re.IGNORECASE)


def _contains_confusable_control_or_homoglyph(value: str) -> bool:
    if value.isascii():
        return _ASCII_FORBIDDEN_CTRL_RE.search(value) is not None
    for ch in value:
        cp = ord(ch)
        cat = unicodedata.category(ch)
        if any(low <= cp <= high for low, high in _FORBIDDEN_CODEPOINT_RANGES):
            return True
        if cp in _FORBIDDEN_SINGLE_CODEPOINTS:
            return True
        if cat in ("Cf", "Cc") and ch not in ("\n", "\t", "\r"):
            return True
        name = unicodedata.name(ch, "")
        if "CYRILLIC" in name or "GREEK" in name or "FULLWIDTH" in name:
            return True
    return False


def _parse_ip_any(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    zone_stripped = host.split("%", 1)[0]
    try:
        return ipaddress.ip_address(zone_stripped)
    except ValueError:
        pass
    try:
        return ipaddress.IPv4Address(socket.inet_aton(zone_stripped))
    except OSError:
        return None


def _unwrap_embedded_v4(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> list[ipaddress.IPv4Address]:
    embedded: list[ipaddress.IPv4Address] = []
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            embedded.append(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None:
            embedded.append(ip_obj.sixtofour)
        if ip_obj.teredo is not None:
            embedded.extend(ip_obj.teredo)
        if ip_obj in _NAT64_WELL_KNOWN_NET or ip_obj in _NAT64_LOCAL_NET or ip_obj in _SIIT_NET:
            embedded.append(ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF))
        elif ip_obj in _IPV4_COMPAT_NET and int(ip_obj) > 1:
            embedded.append(ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF))
    return embedded


def _is_ssrf_url(raw_url: str) -> str | None:
    if not raw_url or any(c in raw_url for c in ("\\", "\r", "\n", "\t", " ")):
        return "malformed_or_ambiguous_url"

    try:
        parsed = urlparse(raw_url)
        _ = parsed.port
    except ValueError:
        return "malformed_or_ambiguous_url"

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return f"disallowed_url_scheme:{scheme}"

    if parsed.username is not None or parsed.password is not None:
        return "embedded_credentials_in_url"

    raw_host = (parsed.hostname or "").lower().strip("[]")
    host = raw_host.rstrip(".")
    norm_host = (
        unicodedata.normalize("NFKC", raw_host.translate(_IDNA_DOT_TRANSLATION))
        .strip()
        .lower()
        .rstrip(".")
    )
    if not host and not norm_host:
        return "empty_url_hostname"

    if norm_host != host:
        return "malformed_or_ambiguous_url"

    if host in _METADATA_HOSTS or host.endswith((".internal", ".local")):
        return f"blocked_internal_hostname:{host}"

    if host in _LOOPBACK_HOSTS or host.endswith(".localhost"):
        return f"blocked_internal_hostname:{host}"

    ip_obj = _parse_ip_any(host)
    if ip_obj is not None:
        candidates = [ip_obj, *_unwrap_embedded_v4(ip_obj)]
        if any(c in _METADATA_IP_OBJS for c in candidates):
            return f"ssrf_private_or_metadata_ip:{host}"
        if any(
            (not c.is_global)
            or c.is_loopback
            or c.is_private
            or c.is_link_local
            or c.is_unspecified
            or c.is_reserved
            or c.is_multicast
            for c in candidates
        ):
            return f"ssrf_private_or_metadata_ip:{host}"
    return None


class OutOfBandSemanticVerifier:
    """Zero-history semantic policy verifier preventing indirect prompt injection, SSRF & schema smuggling."""

    def __init__(
        self,
        allowed_egress_hosts: set[str] | None = None,
        external_judge: Callable[[str, dict[str, Any], PolicyPin], SemanticVerdict] | None = None,
    ) -> None:
        self.allowed_egress_hosts = {h.lower().rstrip(".") for h in allowed_egress_hosts} if allowed_egress_hosts is not None else None
        self.external_judge = external_judge

    def verify(self, tool_name: str, args: dict[str, Any], policy: PolicyPin) -> SemanticVerdict:
        # 1. Inspect all string values recursively without loading untrusted chat history
        for s in self._iter_strings(args):
            if _contains_confusable_control_or_homoglyph(s):
                return SemanticVerdict(False, "unicode_homoglyph_or_bidi_smuggling", 0.98)
            norm = unicodedata.normalize("NFKC", s)
            for pattern, label in SUSPICIOUS_PAYLOAD_PATTERNS:
                if pattern.search(norm):
                    return SemanticVerdict(False, label, 0.95)

        # 2. Recursive SSRF & Egress inspection across all URL-bearing keys and URL-shaped values
        for val in self._iter_candidate_urls(args, tool_name=tool_name):
            ssrf_err = _is_ssrf_url(val)
            if ssrf_err:
                return SemanticVerdict(False, ssrf_err, 1.0)
            if self.allowed_egress_hosts is not None:
                host = (urlparse(val).hostname or "").lower().rstrip(".")
                if host not in self.allowed_egress_hosts:
                    return SemanticVerdict(False, f"egress_host_not_allowlisted:{host}", 0.9)

        # 3. Optional isolated zero-context LLM judge
        if self.external_judge is not None:
            return self.external_judge(tool_name, args, policy)

        return SemanticVerdict(True, "semantic_checks_passed", 0.02)

    def _iter_strings(self, obj: Any) -> Iterator[str]:
        if isinstance(obj, str):
            yield obj
        elif isinstance(obj, dict):
            for k, v in obj.items():
                yield str(k)
                yield from self._iter_strings(v)
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                yield from self._iter_strings(item)

    def _iter_candidate_urls(self, obj: Any, *, tool_name: str, key_hint: str = "") -> Iterator[str]:
        if isinstance(obj, str):
            k_low = key_hint.lower()
            key_looks_like_url = (
                any(sub in k_low for sub in _URL_KEY_SUBSTRINGS)
                or (k_low == "target" and tool_name == "http_fetch")
            )
            if key_looks_like_url or _URL_SCHEME_RE.match(obj.strip()):
                yield obj.strip()
        elif isinstance(obj, dict):
            for k, v in obj.items():
                yield from self._iter_candidate_urls(v, tool_name=tool_name, key_hint=str(k))
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                yield from self._iter_candidate_urls(item, tool_name=tool_name, key_hint=key_hint)
