"""The one error body of the platform (contracts/error.schema.json)."""


class Deny(Exception):
    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        rule: int | None = None,
        details: dict[str, object] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message
        self.rule, self.details = rule, details
        self.headers = headers

    def body(self, run_id: str | None) -> dict[str, object]:
        error: dict[str, object] = {
            "code": self.code,
            "message": self.message,
            "status": self.status,
        }
        if self.rule is not None:
            error["rule"] = self.rule
        if self.details is not None:
            error["details"] = self.details
        if run_id is not None:
            error["run_id"] = run_id
        return {"error": error}
