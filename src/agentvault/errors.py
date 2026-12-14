"""Minimal exception hierarchy with stable CLI exit codes."""


class AgentVaultError(Exception):
    exit_code = 1


class ProjectNotProtectedError(AgentVaultError):
    """The target directory has no recorded AgentVault protection state."""

    exit_code = 2


class UnsafePathError(AgentVaultError):
    """Refused an unsafe path (e.g., vault directory inside the repository)."""

    exit_code = 3


class TransformError(AgentVaultError):
    """Codebase protection or restoration could not be completed safely."""

    exit_code = 7


class VerificationFailed(AgentVaultError):
    """Functional tests or performance benchmarks failed verification."""

    exit_code = 8
