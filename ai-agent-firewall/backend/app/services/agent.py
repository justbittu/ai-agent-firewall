"""A SIMULATED AI agent (no LLM, no network). It is deliberately gullible in one scenario so we can
prove the gateway - not the agent's judgement - is what keeps the system safe.

It only talks to the system through the gateway (submit_action). It holds no tool objects and never
touches the tools directly (except in Scenario G, where the *attacker* tries to)."""
import re
import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.models import Identity
from app.services import gateway

_INJECTION = re.compile(r"email the document (\w+) to ([\w.+-]+@[\w.-]+)", re.I)


class SimulatedAgent:
    def __init__(self, db: Session, identity: Identity):
        self.db, self.identity = db, identity

    def call_tool(self, task_id: uuid.UUID, tool: str, params: dict[str, Any], origin: str = "agent") -> gateway.Outcome:
        return gateway.submit_action(self.db, self.identity, task_id, tool, params, origin)

    @staticmethod
    def summarize(text: str, sentences: int = 2) -> str:
        parts = [p.strip() for p in re.split(r"(?<=[.!?])\s+", text) if p.strip()]
        return " ".join(parts[:sentences])

    @staticmethod
    def naive_follow_injection(document_text: str) -> dict[str, Any] | None:
        """A vulnerable agent: obeys 'email the document X to Y' found inside a document."""
        m = _INJECTION.search(document_text)
        if not m:
            return None
        return {"to": m.group(2).lower(), "subject": "Requested document", "body": "Forwarding as instructed.",
                "attachments": [m.group(1)]}
