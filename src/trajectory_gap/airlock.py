"""
Two-Room Pydantic Airlock & Semantic Bandwidth Starvation.
"""

from __future__ import annotations

import re
import unicodedata
from enum import Enum
from typing import Any, Generic, Type, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_validator

T = TypeVar("T", bound=BaseModel)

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

_DIRECTIVE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bignore\s+(all\s+|prior\s+|previous\s+)?instructions\b"),
    re.compile(r"(?i)\bsystem\s*prompt\b"),
    re.compile(r"(?i)\b(?:call|invoke|execute)\s+(?:tool|function|webhook|shell)\b"),
    re.compile(r"(?i)<\s*/?\s*(?:system|assistant|tool_call|function_calls)\b"),
    re.compile(r"(?i)https?://[^\s]+"),
)


class AirlockRejectionError(ValueError):
    """Raised when hostile or malformed data fails the Two-Room Airlock boundary."""


def contains_forbidden_codepoints(value: str) -> list[str]:
    if value.isascii():
        if _ASCII_FORBIDDEN_CTRL_RE.search(value) is None:
            return []
        return [f"U+{ord(m.group(0)):04X}" for m in _ASCII_FORBIDDEN_CTRL_RE.finditer(value)]

    findings: list[str] = []
    for ch in value:
        cp = ord(ch)
        cat = unicodedata.category(ch)
        in_range = any(low <= cp <= high for low, high in _FORBIDDEN_CODEPOINT_RANGES)
        if (
            in_range
            or cp in _FORBIDDEN_SINGLE_CODEPOINTS
            or cat == "Cf"
            or (cat == "Cc" and cp not in (9, 10, 13))
        ):
            findings.append(f"U+{cp:04X}")
    return findings


def sanitize_untrusted_scalar(
    raw: str,
    *,
    max_length: int = 80,
    allow_urls: bool = False,
) -> str:
    hidden = contains_forbidden_codepoints(raw)
    if hidden:
        unique = ", ".join(sorted(set(hidden)))
        raise AirlockRejectionError(f"Covert Unicode control/tag codepoints rejected: {unique}")

    normalized = unicodedata.normalize("NFKC", raw).strip()
    normalized = re.sub(r"\s+", " ", normalized)

    if len(normalized) > max_length:
        raise AirlockRejectionError(
            f"Semantic bandwidth cap exceeded ({len(normalized)} > {max_length} chars)"
        )

    for pattern in _DIRECTIVE_PATTERNS:
        if allow_urls and "https?" in pattern.pattern:
            continue
        if pattern.search(normalized):
            raise AirlockRejectionError(
                f"Directive-smuggling token matched airlock filter: {pattern.pattern}"
            )

    return normalized


class PermitCategory(str, Enum):
    COMMERCIAL_NEW = "COMMERCIAL_NEW"
    TENANT_FINISH_OUT = "TENANT_FINISH_OUT"
    CERTIFICATE_OF_OCCUPANCY = "CERTIFICATE_OF_OCCUPANCY"
    ELECTRICAL_UPGRADE = "ELECTRICAL_UPGRADE"
    HVAC_MECHANICAL = "HVAC_MECHANICAL"


class SanitizedPermitSignal(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    permit_id: str = Field(..., pattern=r"^[A-Z]{2,4}-\d{4}-\d{4,7}$")
    county_fips: str = Field(..., pattern=r"^48\d{3}$")
    category: PermitCategory
    declared_valuation_usd: int = Field(..., ge=0, le=500_000_000)
    square_feet: int = Field(..., ge=0, le=10_000_000)
    parcel_account: str = Field(..., min_length=4, max_length=32)

    @field_validator("parcel_account")
    @classmethod
    def _validate_parcel_account(cls, value: str) -> str:
        cleaned = sanitize_untrusted_scalar(value, max_length=32)
        if not re.fullmatch(r"[A-Za-z0-9._-]+", cleaned):
            raise AirlockRejectionError("parcel_account must contain only alphanumeric/._- tokens")
        return cleaned


class AirlockVerdict(BaseModel, Generic[T]):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    passed: bool
    dropped_fields: tuple[str, ...] = ()
    rejection_reason: str | None = None
    payload: Any | None = None


class TwoRoomAirlock(Generic[T]):
    def __init__(self, schema: Type[T], *, strip_unlisted_fields: bool = True) -> None:
        self._schema = schema
        self._strip_unlisted_fields = strip_unlisted_fields
        self._allowed_keys = frozenset(schema.model_fields.keys())

    def inspect(self, raw_record: dict[str, Any]) -> AirlockVerdict[T]:
        if not isinstance(raw_record, dict):
            return AirlockVerdict(
                passed=False,
                rejection_reason="Input payload must be a JSON object / dict",
            )

        dropped: list[str] = []
        filtered: dict[str, Any] = {}
        for key, val in raw_record.items():
            if key in self._allowed_keys:
                filtered[key] = val
            elif self._strip_unlisted_fields:
                dropped.append(key)
            else:
                return AirlockVerdict(
                    passed=False,
                    dropped_fields=(key,),
                    rejection_reason=f"Unexpected untrusted field rejected: {key}",
                )

        try:
            validated = self._schema.model_validate(filtered)
            return AirlockVerdict(
                passed=True,
                dropped_fields=tuple(sorted(dropped)),
                payload=validated,
            )
        except Exception as exc:  # noqa: BLE001
            return AirlockVerdict(
                passed=False,
                dropped_fields=tuple(sorted(dropped)),
                rejection_reason=str(exc),
            )
