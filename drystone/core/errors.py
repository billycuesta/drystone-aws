"""User-actionable Drystone errors."""

from __future__ import annotations


class UserError(RuntimeError):
    """Error caused by CLI input or environment that does not need crash reporting."""
