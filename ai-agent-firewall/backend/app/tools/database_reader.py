from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import InvalidRequest
from app.models import ActionRequest, Dataset, DemoRecord, ToolRead
from app.security.params import DatabaseReaderParams
from app.tools.base import ProtectedTool, ToolResult


class DatabaseReaderTool(ProtectedTool):
    name = "database_reader"
    description = "Reads seeded demo records. No SQL is ever accepted - only dataset + record key / export."
    operations = ("read_record", "export_all")
    params_model = DatabaseReaderParams

    def operation_of(self, params) -> str:
        return params.operation

    def _perform(self, db: Session, action: ActionRequest, params: dict) -> ToolResult:
        ds = db.get(Dataset, params["dataset"])
        if ds is None:
            raise InvalidRequest("DATASET_NOT_FOUND", "Dataset does not exist.")
        q = select(DemoRecord).where(DemoRecord.dataset == ds.name).order_by(DemoRecord.record_key)
        if params["operation"] == "read_record":
            q = q.where(DemoRecord.record_key == params["record_key"])
        rows = db.scalars(q).all()
        if params["operation"] == "read_record" and not rows:
            raise InvalidRequest("RECORD_NOT_FOUND", "Record does not exist.")
        db.add(ToolRead(action_id=action.id, task_id=action.task_id, tool=self.name, resource_id=f"dataset:{ds.name}",
                        classification=ds.classification, record_count=len(rows)))
        db.flush()
        return ToolResult(
            output={"dataset": ds.name, "classification": ds.classification,
                    "records": [{"key": r.record_key, **r.data} for r in rows]},
            summary={"dataset": ds.name, "operation": params["operation"], "records_returned": len(rows),
                     "classification": ds.classification})
