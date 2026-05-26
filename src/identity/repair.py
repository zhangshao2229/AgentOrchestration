"""Administrator repair flow for group-to-role mappings.

When a group's immutable external ID is temporarily missing (e.g., during
a rename in the identity provider), an administrator can use this flow to
re-establish the correct mapping without relying on display-name fallback.
"""

from __future__ import annotations

from typing import Callable, Optional

from .exceptions import UnauthorizedRepairError
from .models import AuditEntry, GroupMapping, RepairRequest, WorkspaceRole


class RepairFlow:
    """Administrator-approved repair flow for broken group mappings.

    Usage:
        repair_flow = RepairFlow(is_admin_check=my_check_func)
        repair = repair_flow.create_repair(external_id="abc-123", ...)
    """

    def __init__(
        self,
        is_admin_check: Callable[[str], bool],
    ) -> None:
        """Initialize the repair flow.

        Args:
            is_admin_check: A callable that receives a user_id (str) and
                           returns True if the user is an administrator.
        """
        self._is_admin = is_admin_check
        self._audit_log: list[AuditEntry] = []
        self._repairs: list[RepairRequest] = []

    def create_repair(
        self,
        external_id: str,
        display_name: str,
        role: WorkspaceRole,
        approved_by: str,
        reason: str = "",
    ) -> RepairRequest:
        """Create a new repair request.

        The repair establishes a group mapping using the immutable external ID.
        This is the ONLY way to create a mapping when the external ID was lost.

        Args:
            external_id: The immutable external ID of the group.
            display_name: The current display name of the group.
            role: The workspace role to assign.
            approved_by: The user ID of the administrator approving this repair.
            reason: Human-readable reason for the repair.

        Returns:
            The created RepairRequest.

        Raises:
            UnauthorizedRepairError: If approved_by is not an administrator.
        """
        # Validate administrator approval
        if not self._is_admin(approved_by):
            self._audit(
                action="repair_denied_unauthorized",
                external_id=external_id,
                display_name=display_name,
                actor=approved_by,
                detail=f"Non-admin user '{approved_by}' attempted repair",
            )
            raise UnauthorizedRepairError(approved_by)

        # Create and validate the repair request
        repair = RepairRequest(
            external_id=external_id,
            display_name=display_name,
            role=role,
            approved_by=approved_by,
            reason=reason,
        )
        repair.validate()

        self._repairs.append(repair)

        self._audit(
            action="repair_created",
            external_id=external_id,
            display_name=display_name,
            role=role.value,
            actor=approved_by,
            detail=f"Repair approved by admin '{approved_by}'",
        )

        return repair

    def get_repair_history(
        self,
        external_id: Optional[str] = None,
    ) -> list[RepairRequest]:
        """Get repair history. Optionally filter by external ID."""
        if external_id:
            return [
                r for r in self._repairs
                if r.external_id == external_id
            ]
        return list(self._repairs)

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
