"""Execution grants: the unforgeable-by-the-agent token that protected tools demand.

A grant is an HMAC over (action id, tool, params hash) signed with a server-side secret.
A tool will run ONLY if (1) the signature is valid, (2) the parameters it was handed hash to
the same value, AND (3) the database says that exact action is currently in EXECUTING state
(set by the gateway inside the enforcement transaction). See app/tools/base.py.
"""
import hashlib
import hmac
from dataclasses import dataclass

from app.config import get_settings


@dataclass(frozen=True)
class ExecutionGrant:
    action_id: str
    tool: str
    params_hash: str
    signature: str


def _sign(action_id: str, tool: str, params_hash: str) -> str:
    key = ("grant:" + get_settings().secret_key).encode()
    return hmac.new(key, f"{action_id}|{tool}|{params_hash}".encode(), hashlib.sha256).hexdigest()


def mint_grant(action_id: str, tool: str, params_hash: str) -> ExecutionGrant:
    """Called ONLY by the enforcement layer (services/gateway.py)."""
    return ExecutionGrant(action_id, tool, params_hash, _sign(action_id, tool, params_hash))


def signature_valid(grant: ExecutionGrant) -> bool:
    return hmac.compare_digest(grant.signature, _sign(grant.action_id, grant.tool, grant.params_hash))
