"""Secure group-to-role mapper.

Removes the insecure display-name fallback that allowed role escalation
through group rename or spoofing attacks.
"""

from __future__ import annotations

from typing import Optional

from .exceptions import (
    DuplicateDisplayNameError,
    MissingExternalIdError,
)
from .models import AuditEntry, GroupMapping, WorkspaceRole


class GroupRoleMapper:
    """Maps external identity provider groups to workspace roles.

    Security guarantees:
    - Role mapping relies ONLY on immutable external IDs.
    - No display-name fallback path exits.
    - All denied lookups are logged for audit.
    - Duplicate display names are detected and reported.
    """

    def __init__(self) -> None:
        # Store: external_id -> GroupMapping
        self._mappings: dict[str, GroupMapping] = {}
        # Audit log: append-only
        self._audit_log: list[AuditEntry] = []
        # Index display names for duplicate detection (not for lookup!)
        self._display_name_index: dict[str, set[str]] = {}

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def get_role_for_group(
        self,
        external_id: Optional[str],
        display_name: str,
    ) -> Optional[WorkspaceRole]:
        """Resolve a workspace role for a group.

        Args:
            external_id: The IdP's immutable external group ID.
                         Must NOT be None or empty.
            display_name: Human-readable group name (for logging only).

        Returns:
            WorkspaceRole if a mapping exists, None otherwise.

        Raises:
            MissingExternalIdError: If external_id is None or empty and
                                    no mapping can be resolved without it.

        Security:
            This method NEVER falls back to display-name matching.
            If external_id is missing, the lookup is denied and logged.
        """
        # Validate: external_id is required
        if not external_id or not external_id.strip():
            self._audit(
                action="lookup_denied",
                display_name=display_name,
                detail="No external ID provided; display-name fallback is forbidden",
            )
            raise MissingExternalIdError(display_name)

        # Look up by immutable external ID
        mapping = self._mappings.get(external_id)

        if mapping is None or not mapping.enabled:
            self._audit(
                action="lookup_denied",
                external_id=external_id,
                display_name=display_name,
                detail="No active mapping found for this external ID",
            )
            return None

        # Detect if the display name has changed (potential rename in progress)
        if mapping.display_name != display_name:
            self._audit(
                action="display_name_mismatch",
                external_id=external_id,
                display_name=display_name,
                detail=(
                    f"Mapping has display_name='{mapping.display_name}' "
                    f"but lookup used '{display_name}'. "
                    f"Group may have been renamed."
                ),
            )
            # Still return the role since we matched by immutable external ID
            # This is safe: the external_id is the source of truth

        return mapping.role

    def upsert_mapping(
        self,
        external_id: str,
        display_name: str,
        role: WorkspaceRole,
        actor: Optional[str] = None,
    ) -> GroupMapping:
        """Create or update a group-to-role mapping.

        Only accepts immutable external_id — no display-name-only entries.
        """
        if not external_id or not external_id.strip():
            raise ValueError("external_id is required and must not be empty")

        mapping = GroupMapping(
            external_id=external_id,
            display_name=display_name,
            role=role,
        )

        # Update display name index
        if external_id in self._mappings:
            old_name = self._mappings[external_id].display_name
            if old_name in self._display_name_index:
                self._display_name_index[old_name].discard(external_id)
                if not self._display_name_index[old_name]:
                    del self._display_name_index[old_name]

        self._mappings[external_id] = mapping

        self._display_name_index.setdefault(display_name, set()).add(external_id)

        # Warn about duplicate display names (but allow it — just log)
        if len(self._display_name_index[display_name]) > 1:
            self._audit(
                action="duplicate_display_name_warning",
                display_name=display_name,
                detail=(
                    f"Display name '{display_name}' now maps to "
                    f"multiple external IDs: {sorted(self._display_name_index[display_name])}"
                ),
                actor=actor,
            )

        self._audit(
            action="mapping_created" if external_id not in self._mappings else "mapping_updated",
            external_id=external_id,
            display_name=display_name,
            role=role.value,
            actor=actor,
        )

        return mapping

    def remove_mapping(
        self,
        external_id: str,
        actor: Optional[str] = None,
    ) -> bool:
        """Remove a group mapping (soft-delete by disabling).

        Returns True if a mapping was found and disabled.
        """
        mapping = self._mappings.get(external_id)
        if mapping is None:
            return False

        mapping.enabled = False

        # Update display name index
        if mapping.display_name in self._display_name_index:
            self._display_name_index[mapping.display_name].discard(external_id)
            if not self._display_name_index[mapping.display_name]:
                del self._display_name_index[mapping.display_name]

        self._audit(
            action="mapping_disabled",
            external_id=external_id,
            display_name=mapping.display_name,
            actor=actor,
        )
        return True

    def get_mapping(self, external_id: str) -> Optional[GroupMapping]:
        """Get a mapping by external ID (returns None if not found or disabled)."""
        mapping = self._mappings.get(external_id)
        if mapping is None or not mapping.enabled:
            return None
        return mapping

    def list_active_mappings(self) -> list[GroupMapping]:
        """Return all enabled mappings."""
        return [m for m in self._mappings.values() if m.enabled]

    # ------------------------------------------------------------------
    # Audit
    # ------------------------------------------------------------------

    @property
    def audit_log(self) -> list[AuditEntry]:
        """Read-only view of the audit log."""
        return list(self._audit_log)

    def _audit(
        self,
        action: str,
        external_id: Optional[str] = None,
        display_name: Optional[str] = None,
        role: Optional[str] = None,
        actor: Optional[str] = None,
        detail: str = "",
    ) -> None:
        """Record an audit entry."""
        entry = AuditEntry(
            action=action,
            external_id=external_id,
            display_name=display_name,
            role=role,
            actor=actor,
            detail=detail,
        )
        self._audit_log.append(entry)
