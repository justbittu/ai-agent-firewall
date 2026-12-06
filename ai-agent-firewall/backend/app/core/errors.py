"""Application errors. They carry a stable machine-readable code and a safe message
(never a stack trace, never a secret)."""
from typing import Any


class FirewallError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 400, details: dict[str, Any] | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.details = details or {}


class NotFound(FirewallError):
    def __init__(self, code: str, message: str, details: dict | None = None):
        super().__init__(code, message, 404, details)


class Forbidden(FirewallError):
    def __init__(self, code: str, message: str, details: dict | None = None):
        super().__init__(code, message, 403, details)


class Conflict(FirewallError):
    def __init__(self, code: str, message: str, details: dict | None = None):
        super().__init__(code, message, 409, details)


class Unauthorized(FirewallError):
    def __init__(self, code: str = "AUTH_REQUIRED", message: str = "Authentication required."):
        super().__init__(code, message, 401)


class InvalidRequest(FirewallError):
    def __init__(self, code: str, message: str, details: dict | None = None):
        super().__init__(code, message, 422, details)


class UnauthorizedToolCall(FirewallError):
    """Raised by a protected tool that was invoked without a valid gateway grant."""

    def __init__(self, reason: str):
        super().__init__("TOOL_CALL_NOT_AUTHORIZED",
                         "Protected tool refused to run: no valid gateway authorization.", 403,
                         {"reason": reason})
