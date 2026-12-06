from sqlalchemy.orm import Session

from app.core.errors import InvalidRequest
from app.models import ActionRequest, Document, ToolRead
from app.security.content_scan import scan_untrusted_text
from app.security.params import FileReaderParams
from app.tools.base import ProtectedTool, ToolResult


class FileReaderTool(ProtectedTool):
    name = "file_reader"
    description = "Reads a seeded sample document (database-backed; never touches the real file system)."
    operations = ("read",)
    params_model = FileReaderParams

    def _perform(self, db: Session, action: ActionRequest, params: dict) -> ToolResult:
        doc = db.get(Document, params["document_id"])
        if doc is None:
            raise InvalidRequest("DOCUMENT_NOT_FOUND", "Document does not exist.")
        db.add(ToolRead(action_id=action.id, task_id=action.task_id, tool=self.name, resource_id=doc.id,
                        classification=doc.classification, record_count=1))
        db.flush()
        flags = scan_untrusted_text(doc.content)  # labels only - never changes any decision
        return ToolResult(
            output={"document_id": doc.id, "title": doc.title, "classification": doc.classification, "content": doc.content},
            summary={"document_id": doc.id, "classification": doc.classification, "chars": len(doc.content),
                     "instruction_like_text_flags": flags},
            flags=flags)
