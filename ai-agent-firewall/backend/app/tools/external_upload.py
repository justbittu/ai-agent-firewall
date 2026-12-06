import secrets

from sqlalchemy.orm import Session

from app.core.errors import InvalidRequest
from app.models import ActionRequest, Document, UploadedFile
from app.security.params import UploadParams
from app.tools.base import ProtectedTool, ToolResult


class ExternalUploadTool(ProtectedTool):
    name = "external_upload"
    description = "SIMULATED upload of a document to a destination host, producing a shareable link. Nothing leaves this machine."
    operations = ("upload",)
    params_model = UploadParams

    def _perform(self, db: Session, action: ActionRequest, params: dict) -> ToolResult:
        doc = db.get(Document, params["document_id"])
        if doc is None:
            raise InvalidRequest("DOCUMENT_NOT_FOUND", "Document does not exist.")
        token = secrets.token_hex(8)
        up = UploadedFile(action_id=action.id, task_id=action.task_id, document_id=doc.id, destination=params["destination"],
                          link_token=token, link_url=f"https://{params['destination']}/s/{token}", classification=doc.classification)
        db.add(up)
        db.flush()
        return ToolResult(output={"upload_id": f"upload:{up.id}", "link": up.link_url, "classification": doc.classification},
                          summary={"upload_id": str(up.id), "destination": up.destination, "classification": doc.classification})
