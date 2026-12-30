from database.repository import Repository


class AuditLogger:
    def __init__(self, repository: Repository):
        self.repository = repository

    def record(self, event_type: str, **details: object) -> str:
        if not event_type.strip():
            raise ValueError("Audit event type is required")
        return self.repository.append_audit_event(event_type, details)

    def verify(self) -> bool:
        return self.repository.verify_audit_chain()