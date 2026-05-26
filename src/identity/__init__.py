"""Identity group role mapping module.

Provides secure group-to-role mapping that prevents role escalation
through group rename attacks. Requires immutable external IDs for all
role assignments and provides an audited administrator repair flow.
"""

from .models import GroupMapping, AuditEntry, WorkspaceRole, RepairRequest
from .role_mapper import GroupRoleMapper
from .repair import RepairFlow
from .exceptions import (
    IdentityError,
    MissingExternalIdError,
    DuplicateDisplayNameError,
    UnauthorizedRepairError,
)

__all__ = [
    "GroupMapping",
    "AuditEntry",
    "WorkspaceRole",
    "RepairRequest",
    "GroupRoleMapper",
    "RepairFlow",
    "IdentityError",
    "MissingExternalIdError",
    "DuplicateDisplayNameError",
    "UnauthorizedRepairError",
]
