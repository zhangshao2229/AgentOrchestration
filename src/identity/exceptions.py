"""Identity module exceptions."""


class IdentityError(Exception):
    """Base error for identity module."""


class MissingExternalIdError(IdentityError):
    """Raised when a group lookup is attempted without an immutable external ID."""

    def __init__(self, display_name: str) -> None:
        self.display_name = display_name
        super().__init__(
            f"Group '{display_name}' has no external ID. "
            f"Display-name-only matching is not allowed for security. "
            f"Use the admin repair flow to restore the mapping."
        )


class DuplicateDisplayNameError(IdentityError):
    """Raised when multiple groups share the same display name."""

    def __init__(self, display_name: str, external_ids: list[str]) -> None:
        self.display_name = display_name
        self.external_ids = external_ids
        super().__init__(
            f"Multiple groups share the display name '{display_name}': "
            f"{external_ids}. Role mapping requires unique display "
            f"names or explicit external ID references."
        )


class UnauthorizedRepairError(IdentityError):
    """Raised when a non-admin attempts a repair operation."""

    def __init__(self, user_id: str) -> None:
        self.user_id = user_id
        super().__init__(
            f"User '{user_id}' is not authorized to perform identity repair operations."
        )
