"""Shared error type for headless (non-interactive) execution.

Kept in its own tiny module so both ``shell`` and the headless ``runner`` can
import it without creating an import cycle.
"""

from __future__ import annotations


class HeadlessPromptError(Exception):
    """Raised when a code path would block on interactive input, but the shell
    is running headlessly.

    Carries the flag and/or environment variable that would supply the value,
    so the runner can turn the hang into an actionable "pass --X" message.
    """

    def __init__(
        self,
        message: str = "",
        *,
        flag: str | None = None,
        env: str | None = None,
    ) -> None:
        if not message:
            if flag and env:
                message = f"Needs {flag} (or ${env}) in non-interactive mode"
            elif flag:
                message = f"Needs {flag} in non-interactive mode"
            elif env:
                message = f"Needs ${env} in non-interactive mode"
            else:
                message = "Interactive input is not available in non-interactive mode"
        super().__init__(message)
        self.flag = flag
        self.env = env
        self.message = message
