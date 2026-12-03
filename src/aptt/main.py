"""APTT CLI entry point.

The implementation is temporarily delegated to the legacy internal namespace
while the module migration is completed without breaking existing imports.
"""

from vre.main import run

__all__ = ["run"]
