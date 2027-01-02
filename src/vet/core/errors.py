"""Expected, user-facing errors.

Anything raised from these classes is reported as a clean CLI error instead
of a traceback. Unexpected exceptions are left alone so bugs stay visible.
"""


class VetError(Exception):
    """Base class for expected vet errors."""


class ConfigError(VetError):
    """The configuration file or an override is invalid."""


class IntakeError(VetError):
    """A target file could not be read or admitted."""


class DownloadError(IntakeError):
    """A download failed."""


class UnsafeUrlError(DownloadError):
    """A URL violates the download policy (for example, not HTTPS)."""


class DownloadTooLargeError(DownloadError):
    """A download exceeded the configured size limit."""


class QuarantineError(IntakeError):
    """The quarantine could not be created or written safely."""


class ExpectationError(VetError):
    """A provenance expectation manifest or CLI expectation value is invalid."""


class PluginError(VetError):
    """Base class for plugin related errors."""


class UnknownPluginError(PluginError):
    """A plugin name was requested that is not registered."""


class LockfileError(VetError):
    """tools.lock is missing or invalid."""


class StorageError(VetError):
    """The SQLite store could not complete an operation."""


class ApprovalError(VetError):
    """A human approval could not be recorded (invalid input, no scan, REJECT)."""


class HashListError(VetError):
    """An allowlist or blocklist entry could not be validated or recorded."""


class RepoError(IntakeError):
    """Repository metadata or archive could not be fetched safely."""
