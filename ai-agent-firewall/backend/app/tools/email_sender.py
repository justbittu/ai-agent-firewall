import hashlib

from sqlalchemy.orm import Session

from app.models import ActionRequest, SentEmail
from app.security.classification import highest
from app.security.context import resolve_resources
from app.security.params import EmailParams
from app.tools.base import ProtectedTool, ToolResult


class EmailSenderTool(ProtectedTool):
    name = "email_sender"
    description = "SIMULATED email. A row in sent_emails is the only 'delivery'; no real email is ever sent."
    operations = ("send",)
    params_model = EmailParams

    def _perform(self, db: Session, action: ActionRequest, params: dict) -> ToolResult:
        cls = highest(r.classification for r in resolve_resources(db, self.name, params))
        mail = SentEmail(action_id=action.id, task_id=action.task_id, to_address=params["to"],
                         subject=params["subject"][:200], body_length=len(params["body"]),
                         body_sha256=hashlib.sha256(params["body"].encode()).hexdigest(),
                         attachments=params["attachments"], classification=cls)
        db.add(mail)
        db.flush()
        return ToolResult(output={"email_id": str(mail.id), "status": "SENT (simulated)", "to": mail.to_address},
                          summary={"email_id": str(mail.id), "to": mail.to_address, "classification": cls})
