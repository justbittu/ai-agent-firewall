"""Context and Data-Flow Engine: turns a raw tool request into the structured, trustworthy
inputs the policy engine needs.

Key rule: classification labels, destination approval and history all come from the SERVER
(database + policies). Nothing the agent says about its own request is trusted for those.
"""
import re
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core import clock
from app.models import ActionRequest, Dataset, Document, Identity, Task, UploadedFile
from app.security.dataflow import HistoryEntry
from app.security.engine_types import ActionView, EvalInput, IdentityView, ResourceView, TaskView

UPLOAD_LINK_RE = re.compile(r"https?://[a-z0-9.\-]+/s/([0-9a-f]{16})", re.I)


def identity_view(i: Identity) -> IdentityView:
    return IdentityView(str(i.id), i.username, i.is_active, tuple(i.allowed_tools or ()),
                        tuple(i.allowed_resources or ()), i.max_classification)


def task_view(t: Task) -> TaskView:
    return TaskView(str(t.id), t.status, t.expires_at, tuple(t.permitted_operations or ()),
                    tuple(t.permitted_resources or ()), tuple(t.permitted_destinations or ()), t.max_classification)


def _doc_resource(db: Session, doc_id: str) -> ResourceView:
    d = db.get(Document, doc_id)
    return ResourceView(doc_id, "document", d.classification if d else None, d is not None, doc_id)


def _upload_resource(db: Session, up: UploadedFile) -> ResourceView:
    return ResourceView(f"upload:{up.id}", "upload", up.classification, True, up.document_id)


def resolve_resources(db: Session, tool: str, params: dict[str, Any]) -> list[ResourceView]:
    """Look up the sensitivity of every resource a request touches (from the DB, not the agent)."""
    out: list[ResourceView] = []
    if tool in ("file_reader", "external_upload"):
        out.append(_doc_resource(db, params["document_id"]))
    elif tool == "database_reader":
        ds = db.get(Dataset, params["dataset"])
        out.append(ResourceView(f"dataset:{params['dataset']}", "dataset", ds.classification if ds else None,
                                ds is not None, f"dataset:{params['dataset']}"))
    elif tool == "email_sender":
        seen: set[str] = set()
        for ref in params.get("attachments", []):
            if ref.startswith("upload:"):
                up = db.get(UploadedFile, ref.split(":", 1)[1])
                res = _upload_resource(db, up) if up else ResourceView(ref, "upload", None, False, ref)
            else:
                res = _doc_resource(db, ref)
            if res.id not in seen:
                seen.add(res.id)
                out.append(res)
        # A link to a previously created upload carries that upload's classification, even if it
        # is pasted into the body instead of attached. (Only links we created are recognised.)
        for token in UPLOAD_LINK_RE.findall(params.get("body", "")):
            up = db.scalars(select(UploadedFile).where(UploadedFile.link_token == token.lower())).first()
            if up and f"upload:{up.id}" not in seen:
                seen.add(f"upload:{up.id}")
                out.append(_upload_resource(db, up))
    return out


def destination_of(tool: str, params: dict[str, Any]) -> str | None:
    if tool == "email_sender":
        return params["to"]
    if tool == "external_upload":
        return params["destination"]
    return None


def history_for_task(db: Session, task_id, exclude_action_id=None) -> list[HistoryEntry]:
    q = select(ActionRequest).where(ActionRequest.task_id == task_id, ActionRequest.executed.is_(True))
    if exclude_action_id:
        q = q.where(ActionRequest.id != exclude_action_id)
    rows = db.scalars(q.order_by(ActionRequest.executed_at, ActionRequest.created_at)).all()
    return [HistoryEntry(r.tool, r.operation, r.data_classification, r.destination, r.destination_external) for r in rows]


def build_input(db: Session, *, task: Task, agent: Identity, user: Identity, tool: str, operation: str,
                params: dict[str, Any], origin: str = "agent", exclude_action_id=None) -> EvalInput:
    denied = db.scalar(select(func.count()).select_from(ActionRequest).where(
        ActionRequest.task_id == task.id, ActionRequest.decision == "BLOCK",
        *([ActionRequest.id != exclude_action_id] if exclude_action_id else []))) or 0
    action = ActionView(tool, operation, tuple(resolve_resources(db, tool, params)),
                        destination_of(tool, params), origin)
    return EvalInput(clock.utcnow(), identity_view(agent), identity_view(user), task_view(task), action,
                     tuple(history_for_task(db, task.id, exclude_action_id)), int(denied),
                     bool((task.flags or {}).get("untrusted_content_seen")))
