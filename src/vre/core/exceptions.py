"""Domain exceptions."""


class VREError(Exception):
    """Base exception for expected VRE failures."""


class ScanParseError(VREError):
    """Raised when input cannot be parsed as a supported scan format."""


class SourceUnavailableError(VREError):
    """Raised when an external intelligence source is unavailable."""
