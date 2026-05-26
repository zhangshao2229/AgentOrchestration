"""Data models for identity group role mapping."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional


class WorkspaceRole(str, Enum):
    """Available workspace roles."""

    VIEWER = "viewer"
    EDITOR = "editor"
    ADMIN = "admin"
    OWNER = "owner"

    def __lt__(self, other: WorkspaceRole) -> bool:
        """Compare role hierarchy (lower index = lower privilege)."""
        hierarchy = list(WorkspaceRole)
        return hierarchy.index(self) < hierarchy.index(other)


@dataclass
class GroupMapping:
    """A mapping from an IdP group (by immutable external ID) to a workspace role.

    This is the canonical record. Display-name-only lookups are forbidden.
    """

    external_id: str
    display_name: str
    role: WorkspaceRole
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    enabled: bool = True

    @property
    def mapping_id(self) -> str:
        return f"gmap-{self.external_id}"


@dataclass
class RepairRequest:
    """An administrator-initiated repair for a group mapping.

    Required when a group's external ID was temporarily lost (e.g., during
    a rename operation) and a mapping needs to be re-established.
    """

    external_id: str
    display_name: str
    role: WorkspaceRole
    approved_by: str  # admin user ID
    approved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    reason: str = ""

    def validate(self) -> None:
        """Validate repair request fields."""
        if not self.external_id or not self.external_id.strip():
            raise ValueError("external_id must not be empty")
        if not self.display_name or not self.display_name.strip():
            raise ValueError("display_name must not be empty")
        if not self.approved_by or not self.approved_by.strip():
            raise ValueError("approved_by must not be empty")


@dataclass
class AuditEntry:
    """An auditable record of a role mapping operation."""

    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    action: str = ""  # e.g., "lookup_denied", "repair_created", "mapping_updated"
    external_id: Optional[str] = None
    display_name: Optional[str] = None
    role: Optional[str] = None
    actor: Optional[str] = None  # user ID who performed the action
    detail: str = ""
