"""Tests for RepairFlow — the administrator repair flow."""

import pytest

from src.identity.exceptions import UnauthorizedRepairError
from src.identity.models import WorkspaceRole
from src.identity.repair import RepairFlow


def _is_admin(user_id: str) -> bool:
    """Test helper: only 'admin-user' is an admin."""
    return user_id == "admin-user"


class TestRepairFlow:
    """Verify the repair flow:
    1. Only administrators can create repairs
    2. Repairs are logged with full audit metadata
    3. Invalid repair requests are rejected
    """

    @pytest.fixture
    def repair_flow(self) -> RepairFlow:
        return RepairFlow(is_admin_check=_is_admin)

    def test_repair_requires_admin(self, repair_flow: RepairFlow) -> None:
        """SECURITY: Non-admin users must be denied."""
        with pytest.raises(UnauthorizedRepairError) as exc:
            repair_flow.create_repair(
                external_id="idp-001",
                display_name="Engineering",
                role=WorkspaceRole.ADMIN,
                approved_by="regular-user",
                reason="Need admin access",
            )
        assert "regular-user" in str(exc.value)

    def test_repair_by_admin_succeeds(self, repair_flow: RepairFlow) -> None:
        """Admin-approved repair creates a valid repair record."""
        repair = repair_flow.create_repair(
            external_id="idp-001",
            display_name="Engineering",
            role=WorkspaceRole.EDITOR,
            approved_by="admin-user",
            reason="Group rename in IdP caused mapping loss",
        )

        assert repair.external_id == "idp-001"
        assert repair.display_name == "Engineering"
        assert repair.role == WorkspaceRole.EDITOR
        assert repair.approved_by == "admin-user"
        assert "rename" in repair.reason.lower()

    def test_repair_audit_logged(self, repair_flow: RepairFlow) -> None:
        """Every repair must produce an audit entry."""
        repair_flow.create_repair(
            external_id="idp-001",
            display_name="Engineering",
            role=WorkspaceRole.EDITOR,
            approved_by="admin-user",
        )

        entries = repair_flow.audit_log
        assert len(entries) >= 1
        created = [e for e in entries if e.action == "repair_created"]
        assert len(created) == 1
        assert created[0].external_id == "idp-001"
        assert created[0].actor == "admin-user"

    def test_unauthorized_attempt_audited(self, repair_flow: RepairFlow) -> None:
        """Unauthorized repair attempts must also be audited."""
        try:
            repair_flow.create_repair(
                external_id="idp-001",
                display_name="Admins",
                role=WorkspaceRole.ADMIN,
                approved_by="hacker-user",
            )
        except UnauthorizedRepairError:
            pass

        entries = repair_flow.audit_log
        denied = [e for e in entries if e.action == "repair_denied_unauthorized"]
        assert len(denied) == 1
        assert denied[0].actor == "hacker-user"

    def test_repair_history_filtered(self, repair_flow: RepairFlow) -> None:
        """Repair history should be filterable by external ID."""
        repair_flow.create_repair(
            external_id="idp-001", display_name="GroupA",
            role=WorkspaceRole.EDITOR, approved_by="admin-user",
        )
        repair_flow.create_repair(
            external_id="idp-002", display_name="GroupB",
            role=WorkspaceRole.ADMIN, approved_by="admin-user",
        )

        history_a = repair_flow.get_repair_history(external_id="idp-001")
        assert len(history_a) == 1
        assert history_a[0].external_id == "idp-001"

        all_history = repair_flow.get_repair_history()
        assert len(all_history) == 2

    def test_invalid_repair_request_rejected(self, repair_flow: RepairFlow) -> None:
        """Invalid repair requests (empty fields) should be rejected."""
        with pytest.raises(ValueError, match="external_id"):
            repair_flow.create_repair(
                external_id="",
                display_name="GroupA",
                role=WorkspaceRole.VIEWER,
                approved_by="admin-user",
            )

    def test_repair_updates_audit_metadata(self, repair_flow: RepairFlow) -> None:
        """Repair audit entries should contain all required metadata."""
        repair = repair_flow.create_repair(
            external_id="idp-audit",
            display_name="Audited-Group",
            role=WorkspaceRole.OWNER,
            approved_by="admin-user",
            reason="Emergency access recovery",
        )

        assert repair.approved_at is not None
        assert repair.role == WorkspaceRole.OWNER
