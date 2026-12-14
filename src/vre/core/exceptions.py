"""Domain exceptions."""


class APTTError(Exception):
    """Base exception for expected APTT failures."""


class ScanParseError(APTTError):
    """Raised when input cannot be parsed as a supported scan format."""


class SourceUnavailableError(APTTError):
    """Raised when an external intelligence source is unavailable."""


class SourceNotFoundError(SourceUnavailableError):
    """Raised when an external source confirms that the requested record is absent."""


class SourceRateLimitedError(SourceUnavailableError):
    """Raised when an external source continues to rate-limit a request."""


class SourceTransportError(SourceUnavailableError):
    """Raised when an external source cannot be reached reliably."""


class SourceMalformedResponseError(SourceUnavailableError):
    """Raised when an external source returns an invalid or unsupported response."""
