"""Version tracking and drift detection."""

from __future__ import annotations

from pydantic import BaseModel

from sre_secret_manager.core.models import SecretMetadata


class VersionCheckResult(BaseModel):
    """Result of checking cloud secret version against expected baseline."""

    version_changed: bool
    current_version_id: str | None
    expected_version_id: str | None
    drift_detected: bool
    message: str = ""


def check_version_drift(
    current_metadata: SecretMetadata,
    expected_version_id: str | None,
) -> VersionCheckResult:
    """Detect if a cloud secret has changed since the operator read it."""
    if expected_version_id is None:
        # First read or new secret
        return VersionCheckResult(
            version_changed=False,
            current_version_id=current_metadata.version_id,
            expected_version_id=None,
            drift_detected=False,
            message="Initial version baseline established.",
        )

    current_vid = current_metadata.version_id
    if current_vid != expected_version_id:
        return VersionCheckResult(
            version_changed=True,
            current_version_id=current_vid,
            expected_version_id=expected_version_id,
            drift_detected=True,
            message=(
                f"Concurrent modification detected: expected version '{expected_version_id}', "
                f"but cloud secret is now at version '{current_vid}'."
            ),
        )

    return VersionCheckResult(
        version_changed=False,
        current_version_id=current_vid,
        expected_version_id=expected_version_id,
        drift_detected=False,
        message="Version baseline matches current cloud version.",
    )
