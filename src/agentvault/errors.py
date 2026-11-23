"""Exception hierarchy. Every error maps to a stable CLI exit code."""


class AgentVaultError(Exception):
    exit_code = 1


class NotInstalledError(AgentVaultError):
    """The AgentVault home has not been initialised (run `agentvault install`)."""

    exit_code = 2


class ProjectNotFoundError(AgentVaultError):
    exit_code = 2


class AuthError(AgentVaultError):
    """Authentication/authorisation failure (bad token, revoked agent, out-of-scope project)."""

    exit_code = 3


class VaultCorruptError(AgentVaultError):
    """Ciphertext failed authentication, or a structural integrity check failed."""

    exit_code = 4


class ConfirmationRequired(AgentVaultError):
    """A destructive operation was requested without explicit confirmation."""

    exit_code = 5


class LockTimeout(AgentVaultError):
    exit_code = 6


class TransformError(AgentVaultError):
    exit_code = 7


class VerificationFailed(AgentVaultError):
    exit_code = 8
