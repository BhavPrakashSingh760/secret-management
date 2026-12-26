"""Domain exceptions with automatic data-leakage prevention."""

from __future__ import annotations

from typing import Any


class SRESecretError(Exception):
    """Base exception for all sre-secret-manager errors.

    Guarantees that error representations do not leak secret values.
    """

    def __init__(self, message: str, *args: Any, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, *args)
        self.message = message
        self.details = details or {}

    def __str__(self) -> str:
        return self.message

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(message={self.message!r})"


class SecretNotFoundError(SRESecretError):
    """Raised when a secret does not exist in the cloud provider."""


class SecretCreationDisallowedError(SRESecretError):
    """Raised when secret creation is requested or needed but disallowed by policy."""


class MalformedSecretJSONError(SRESecretError):
    """Raised when the existing or input secret document is not valid JSON."""


class NonObjectSecretError(MalformedSecretJSONError):
    """Raised when a secret is valid JSON but not a key-value object (e.g. a list)."""

    def __init__(self, message: str, document: object) -> None:
        super().__init__(message)
        self.document = document


class InvalidKeyError(SRESecretError):
    """Raised when key names violate policy or format constraints."""


class SecretSizeExceededError(SRESecretError):
    """Raised when a secret document exceeds the maximum allowed size."""


class ProviderAuthenticationError(SRESecretError):
    """Raised when provider authentication fails."""


class ProviderAuthorizationError(SRESecretError):
    """Raised when provider permissions are insufficient."""


class ProviderWriteError(SRESecretError):
    """Raised when writing to the cloud provider fails."""


class ProviderReadError(SRESecretError):
    """Raised when reading from the cloud provider fails."""


class LockAcquisitionError(SRESecretError):
    """Raised when a concurrency lock cannot be acquired."""


class ESOSyncError(SRESecretError):
    """Raised when ExternalSecrets synchronization fails or times out."""


class ReloaderRolloutError(SRESecretError):
    """Raised when Stakater Reloader workload rollout fails or times out."""


class PolicyViolationError(SRESecretError):
    """Raised when an operation violates security or operational policy."""


class RollbackError(SRESecretError):
    """Raised when a version rollback fails."""
