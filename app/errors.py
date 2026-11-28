"""One error type for the whole API.  OWNER: Husnain

Raise ApiError(status, code, message) anywhere; main.py turns it into
{"error": {"code": ..., "message": ...}} (CONTRACTS.md section 8). Never put a stack trace,
SQL, file path, or the user's input in the message.
"""


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, headers: dict | None = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.headers = headers or {}