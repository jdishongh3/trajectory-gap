"""
Multi-Tenant RBAC, Scoped API Keys & Cryptographic Role Enforcement (`TenantRBACRegistry`).

Provides hard tenant boundary isolation and least-privilege separation between:
  - Agent runtimes (`proposals:submit`, `proposals:read`, `proposals:verify`) — NEVER able to
    self-approve (`proposals:decide`) or export compliance ledgers (`audit:export`)
  - Scoped human approvers (`proposals:decide`, `roles=("finance-controller",)` or `("security-ciso",)`)
    — preventing self-asserted role spoofing and cross-tenant proposal visibility or tampering
  - Compliance/SIEM exporters (`audit:export`) — read-only tenant-isolated telemetry access.

Stores ONLY SHA-256 hashes of minted `tgk_<key_id>_<secret>` API keys and verifies every
request using constant-time `hmac.compare_digest`.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from pydantic import BaseModel, ConfigDict

if TYPE_CHECKING:
    from trajectory_gap.audit_ledger import SQLiteAuditLedger

_TENANT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{2,64}$")

VALID_SCOPES: frozenset[str] = frozenset(
    {
        "proposals:submit",
        "proposals:read",
        "proposals:decide",
        "proposals:verify",
        "passkeys:register",
        "audit:export",
        "tenant:admin",
    }
)


class TenantPrincipal(BaseModel):
    """Immutable metadata for an issued scoped API key (never stores the raw secret)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    key_id: str
    tenant_id: str
    actor_name: str
    roles: tuple[str, ...] = ()
    scopes: tuple[str, ...] = ()
    key_sha256: str
    created_at_utc: str
    revoked: bool = False


class RBACDecision(BaseModel):
    """Outcome returned by `TenantRBACRegistry.authorize`."""

    model_config = ConfigDict(frozen=True)

    authorized: bool
    principal: TenantPrincipal | None = None
    reason: str


def _hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def extract_bearer_token(auth_header: str | None) -> str | None:
    """Extract token from an HTTP `Authorization: Bearer <token>` header."""
    if not auth_header:
        return None
    parts = auth_header.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    tok = parts[1].strip()
    return tok if tok else None


class TenantRBACRegistry:
    """Thread-safe multi-tenant API key & RBAC registry with optional SQLite WAL persistence."""

    def __init__(self, *, ledger: SQLiteAuditLedger | None = None) -> None:
        self._lock = threading.Lock()
        self._ledger = ledger
        self._principals: dict[str, TenantPrincipal] = {}
        if self._ledger is not None:
            for raw_json in self._ledger.load_all_rbac_keys():
                rec = TenantPrincipal.model_validate_json(raw_json)
                self._principals[rec.key_id] = rec

    def issue_api_key(
        self,
        *,
        tenant_id: str,
        actor_name: str,
        scopes: tuple[str, ...] | list[str],
        roles: tuple[str, ...] | list[str] = (),
    ) -> tuple[TenantPrincipal, str]:
        """
        Mint a new scoped API key (`tgk_<key_id>_<secret>`).
        Returns `(TenantPrincipal, raw_api_key)`. Store `raw_api_key` securely; it is never
        recoverable from the registry after issuance.
        """
        if not isinstance(tenant_id, str) or not _TENANT_ID_RE.fullmatch(tenant_id):
            raise ValueError("tenant_id must match ^[A-Za-z0-9._-]{2,64}$")
        if not isinstance(actor_name, str) or not actor_name.strip():
            raise ValueError("actor_name must be non-empty")
        clean_scopes = tuple(sorted(set(s.strip() for s in scopes if s and s.strip())))
        invalid = set(clean_scopes) - VALID_SCOPES
        if not clean_scopes or invalid:
            raise ValueError(f"Invalid or empty RBAC scopes: {sorted(invalid)}")
        clean_roles = tuple(sorted(set(r.strip() for r in roles if r and r.strip())))

        key_id = f"k_{secrets.token_hex(6)}"
        raw_key = f"tgk_{key_id}_{secrets.token_urlsafe(24)}"
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        principal = TenantPrincipal(
            key_id=key_id,
            tenant_id=tenant_id,
            actor_name=actor_name.strip(),
            roles=clean_roles,
            scopes=clean_scopes,
            key_sha256=_hash_key(raw_key),
            created_at_utc=now,
            revoked=False,
        )
        with self._lock:
            if self._ledger is not None:
                self._ledger.insert_rbac_key(
                    principal.key_id,
                    principal.tenant_id,
                    principal.model_dump_json(),
                    revoked=False,
                )
                self._ledger.append_event(
                    event_type="API_KEY_ISSUED",
                    severity="INFO",
                    actor=principal.actor_name,
                    detail=f"Issued RBAC API key {principal.key_id} for tenant '{principal.tenant_id}'",
                    metadata={
                        "tenant_id": principal.tenant_id,
                        "key_id": principal.key_id,
                        "scopes": list(principal.scopes),
                        "roles": list(principal.roles),
                    },
                )
            self._principals[key_id] = principal
        return principal, raw_key

    def revoke_key(self, key_id: str) -> bool:
        """Immediately revoke an issued API key by `key_id` (persisted if SQLite WAL attached)."""
        with self._lock:
            existing = self._principals.get(key_id)
            if existing is None:
                return False
            updated = existing.model_copy(update={"revoked": True})
            if self._ledger is not None:
                self._ledger.update_rbac_key(key_id, updated.model_dump_json(), revoked=True)
                self._ledger.append_event(
                    event_type="API_KEY_REVOKED",
                    severity="HIGH",
                    actor=updated.actor_name,
                    detail=f"Revoked RBAC API key {key_id} for tenant '{updated.tenant_id}'",
                    metadata={"tenant_id": updated.tenant_id, "key_id": key_id},
                )
            self._principals[key_id] = updated
            return True

    def list_principals(self, *, tenant_id: str | None = None) -> list[TenantPrincipal]:
        with self._lock:
            vals = list(self._principals.values())
        if tenant_id is not None:
            return [p for p in vals if p.tenant_id == tenant_id]
        return vals

    def authenticate(self, raw_api_key: str | None) -> TenantPrincipal | None:
        """Authenticate a `tgk_<key_id>_<secret>` API key in constant time."""
        if not raw_api_key or not isinstance(raw_api_key, str):
            return None
        if not raw_api_key.startswith("tgk_k_"):
            return None
        # Format: tgk_k_<12hex>_<secret>
        parts = raw_api_key.split("_", 3)
        if len(parts) != 4:
            return None
        key_id = f"{parts[1]}_{parts[2]}"
        candidate_hash = _hash_key(raw_api_key)
        with self._lock:
            principal = self._principals.get(key_id)
        if principal is None or principal.revoked:
            return None
        if not hmac.compare_digest(candidate_hash, principal.key_sha256):
            return None
        return principal

    def authorize(
        self,
        raw_api_key: str | None,
        *,
        required_scope: str,
        target_tenant_id: str | None = None,
        claimed_role: str | None = None,
    ) -> RBACDecision:
        """Verify key validity, tenant isolation, scope grant, and optional role claim."""
        principal = self.authenticate(raw_api_key)
        if principal is None:
            return RBACDecision(
                authorized=False,
                principal=None,
                reason="invalid_or_revoked_api_key",
            )
        if target_tenant_id is not None and principal.tenant_id != target_tenant_id:
            return RBACDecision(
                authorized=False,
                principal=principal,
                reason=f"cross_tenant_access_denied:{principal.tenant_id}!={target_tenant_id}",
            )
        if required_scope not in principal.scopes and "tenant:admin" not in principal.scopes:
            return RBACDecision(
                authorized=False,
                principal=principal,
                reason=f"missing_required_scope:{required_scope}",
            )
        if claimed_role is not None:
            allowed_roles = {r.strip().lower() for r in principal.roles}
            if claimed_role.strip().lower() not in allowed_roles:
                return RBACDecision(
                    authorized=False,
                    principal=principal,
                    reason=f"unauthorized_role_claim:{claimed_role}",
                )
        return RBACDecision(
            authorized=True,
            principal=principal,
            reason="authorized",
        )
