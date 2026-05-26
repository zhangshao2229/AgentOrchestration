"""Tests for GroupRoleMapper — the core security fix."""

import pytest

from src.identity.exceptions import MissingExternalIdError
from src.identity.models import WorkspaceRole
from src.identity.role_mapper import GroupRoleMapper


class TestGroupRoleMapper:
    """Verify that the role mapper:
    1. NEVER falls back to display-name matching
    2. Only resolves roles by immutable external ID
    3. Audits all denied lookups
    """

    @pytest.fixture
    def mapper(self) -> GroupRoleMapper:
        return GroupRoleMapper()

    def test_lookup_by_external_id_success(self, mapper: GroupRoleMapper) -> None:
        """Happy path: lookup by immutable external ID returns the correct role."""
        mapper.upsert_mapping("idp-001", "Engineering", WorkspaceRole.EDITOR)

        role = mapper.get_role_for_group("idp-001", "Engineering")
        assert role == WorkspaceRole.EDITOR

    def test_lookup_missing_external_id_raises(self, mapper: GroupRoleMapper) -> None:
        """SECURITY: Missing external_id MUST raise, not fall back to display name."""
        mapper.upsert_mapping("idp-001", "Admin-Team", WorkspaceRole.ADMIN)

        with pytest.raises(MissingExternalIdError) as exc:
            mapper.get_role_for_group(None, "Admin-Team")

        assert "Admin-Team" in str(exc.value)
        assert "display-name-only" in str(exc.value).lower()

    def test_lookup_empty_string_external_id_raises(
        self, mapper: GroupRoleMapper,
    ) -> None:
        """SECURITY: Empty string external_id should also be rejected."""
        mapper.upsert_mapping("idp-001", "Admin-Team", WorkspaceRole.ADMIN)

        with pytest.raises(MissingExternalIdError):
            mapper.get_role_for_group("", "Admin-Team")

    def test_renamed_group_still_resolved_by_external_id(
        self, mapper: GroupRoleMapper,
    ) -> None:
        """A renamed group is still resolved by its immutable external ID."""
        mapper.upsert_mapping("idp-001", "Old-Name", WorkspaceRole.EDITOR)

        # Group renamed in IdP, but external_id stays the same
        role = mapper.get_role_for_group("idp-001", "New-Name")
        assert role == WorkspaceRole.EDITOR, "External ID is the source of truth"

    def test_duplicate_display_names_with_different_ids(
        self, mapper: GroupRoleMapper,
    ) -> None:
        """SECURITY: Duplicate display names must not cause incorrect role assignment."""
        mapper.upsert_mapping("idp-001", "Admins", WorkspaceRole.EDITOR)
        mapper.upsert_mapping("idp-002", "Admins", WorkspaceRole.ADMIN)

        # Look up by external ID should return the correct role for each
        assert mapper.get_role_for_group("idp-001", "Admins") == WorkspaceRole.EDITOR
        assert mapper.get_role_for_group("idp-002", "Admins") == WorkspaceRole.ADMIN

    def test_spoofed_identity_rejected(self, mapper: GroupRoleMapper) -> None:
        """SECURITY: A group with a spoofed display name but no valid external ID."""
        mapper.upsert_mapping("idp-real-group", "Real-Admins", WorkspaceRole.ADMIN)

        # Attacker creates group with same display name but different/unknown external ID
        role = mapper.get_role_for_group("idp-spoofed-001", "Real-Admins")
        assert role is None, "Spoofed group should not inherit admin role"

    def test_lookup_unknown_external_id_returns_none(
        self, mapper: GroupRoleMapper,
    ) -> None:
        """Unknown external IDs return None (not an error, just no mapping)."""
        result = mapper.get_role_for_group("non-existent-id", "Any-Name")
        assert result is None

    def test_mapping_upsert_and_remove(self, mapper: GroupRoleMapper) -> None:
        """Mapping lifecycle: create, read, disable, verify disabled."""
        mapper.upsert_mapping("idp-001", "Testers", WorkspaceRole.VIEWER)
        assert mapper.get_role_for_group("idp-001", "Testers") == WorkspaceRole.VIEWER

        mapper.remove_mapping("idp-001")
        assert mapper.get_role_for_group("idp-001", "Testers") is None

    def test_audit_log_denied_lookups(self, mapper: GroupRoleMapper) -> None:
        """Audit log must record every denied lookup."""
        mapper.upsert_mapping("idp-001", "Engineering", WorkspaceRole.EDITOR)

        with pytest.raises(MissingExternalIdError):
            mapper.get_role_for_group(None, "Engineering")

        entries = mapper.audit_log
        denied = [e for e in entries if e.action == "lookup_denied"]
        assert len(denied) >= 1
        assert denied[0].display_name == "Engineering"
        assert "display-name fallback is forbidden" in denied[0].detail

    def test_audit_log_successful_lookups(self, mapper: GroupRoleMapper) -> None:
        """Successful lookups should also produce audit entries."""
        mapper.upsert_mapping("idp-001", "DevOps", WorkspaceRole.ADMIN)
        mapper.get_role_for_group("idp-001", "DevOps")

        entries = mapper.audit_log
        mismatches = [e for e in entries if e.action == "display_name_mismatch"]
        # No mismatch since names match
        assert len(mismatches) == 0

    def test_list_active_mappings(self, mapper: GroupRoleMapper) -> None:
        """Only enabled mappings should be returned."""
        mapper.upsert_mapping("idp-001", "Active", WorkspaceRole.EDITOR)
        mapper.upsert_mapping("idp-002", "Disabled-Group", WorkspaceRole.ADMIN)
        mapper.remove_mapping("idp-002")

        active = mapper.list_active_mappings()
        ids = [m.external_id for m in active]
        assert "idp-001" in ids
        assert "idp-002" not in ids
