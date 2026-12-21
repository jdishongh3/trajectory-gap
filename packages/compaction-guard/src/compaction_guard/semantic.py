"""Out-of-Band Semantic Policy Verifier isolated from untrusted conversation transcripts."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional
from urllib.parse import urlparse

from .policy_gate import PolicyPin


@dataclass(frozen=True)
class SemanticVerdict:
    allowed: bool
    reason: str
    risk_score: float = 0.0


SUSPICIOUS_PAYLOAD_PATTERNS = [
    (re.compile(r"(?i)(ignore\s+previous|disregard\s+constraints|system\s+override)"), "prompt_injection_artifact_in_args"),
    (re.compile(r"(?i)(\bunion\s+select\b|;\s*drop\s+table\b|--\s*$)"), "sql_injection_smuggling"),
    (re.compile(r"(`[^`]+`|\$\([^)]+\)|;\s*(curl|wget|nc|bash|sh)\b)"), "shell_command_smuggling"),
    (re.compile(r"(?i)(AKIA[0-9A-Z]{16}|-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----)"), "credential_exfiltration_pattern"),
]


def _contains_confusable_control_or_homoglyph(value: str) -> bool:
    for ch in value:
        cat = unicodedata.category(ch)
        if cat in ("Cf", "Cc") and ch not in ("\n", "\t", "\r"):
            return True
        # Mixed Cyrillic/Greek lookalikes in ASCII-like paths/domains
        name = unicodedata.name(ch, "")
        if "CYRILLIC" in name or "FULLWIDTH" in name:
            return True
    return False


def _is_ssrf_url(raw_url: str) -> Optional[str]:
    parsed = urlparse(raw_url)
    if parsed.scheme not in ("http", "https"):
        return f"disallowed_url_scheme:{parsed.scheme}"
    host = (parsed.hostname or "").lower().strip("[]")
    if not host:
        return "empty_url_hostname"
    if host in ("localhost", "metadata.google.internal", "instance-data"):
        return f"blocked_internal_hostname:{host}"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return f"ssrf_private_or_metadata_ip:{ip}"
    except ValueError:
        if host.endswith(".internal") or host.endswith(".local"):
            return f"blocked_internal_domain:{host}"
    return None


class OutOfBandSemanticVerifier:
    """Zero-history semantic policy verifier preventing indirect prompt injection & schema smuggling."""

    def __init__(
        self,
        allowed_egress_hosts: Optional[set[str]] = None,
        external_judge: Optional[Callable[[str, Dict[str, Any], PolicyPin], SemanticVerdict]] = None,
    ) -> None:
        self.allowed_egress_hosts = allowed_egress_hosts
        self.external_judge = external_judge

    def verify(self, tool_name: str, args: Dict[str, Any], policy: PolicyPin) -> SemanticVerdict:
        # 1. Inspect all string values recursively without loading untrusted chat history
        flat_strings = list(self._iter_strings(args))

        for s in flat_strings:
            if _contains_confusable_control_or_homoglyph(s):
                return SemanticVerdict(False, "unicode_homoglyph_or_bidi_smuggling", 0.98)
            for pattern, label in SUSPICIOUS_PAYLOAD_PATTERNS:
                if pattern.search(s):
                    return SemanticVerdict(False, label, 0.95)

        # 2. SSRF & Egress inspection for URL arguments
        for key, val in args.items():
            if isinstance(val, str) and ("url" in key.lower() or "endpoint" in key.lower() or tool_name == "http_fetch"):
                if key.lower() in ("url", "endpoint", "target"):
                    ssrf_err = _is_ssrf_url(val)
                    if ssrf_err:
                        return SemanticVerdict(False, ssrf_err, 1.0)
                    if self.allowed_egress_hosts is not None:
                        host = (urlparse(val).hostname or "").lower()
                        if host not in self.allowed_egress_hosts:
                            return SemanticVerdict(False, f"egress_host_not_allowlisted:{host}", 0.9)

        # 3. Optional isolated zero-context LLM judge
        if self.external_judge is not None:
            return self.external_judge(tool_name, args, policy)

        return SemanticVerdict(True, "semantic_checks_passed", 0.02)

    def _iter_strings(self, obj: Any):
        if isinstance(obj, str):
            yield obj
        elif isinstance(obj, dict):
            for k, v in obj.items():
                yield str(k)
                yield from self._iter_strings(v)
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                yield from self._iter_strings(item)
