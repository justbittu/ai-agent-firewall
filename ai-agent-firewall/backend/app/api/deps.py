from fastapi import Depends, Header
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import Forbidden, Unauthorized
from app.db.session import get_db
from app.models import Identity
from app.security.auth import decode_access_token, hash_api_key


def current_user(authorization: str | None = Header(default=None), db: Session = Depends(get_db)) -> Identity:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise Unauthorized()
    sub = decode_access_token(authorization[7:].strip())
    user = db.get(Identity, sub) if sub else None
    if user is None or user.kind != "USER" or not user.is_active:
        raise Unauthorized("INVALID_TOKEN", "Invalid or expired token. Please sign in again.")
    return user


def require_roles(*roles: str):
    def dep(user: Identity = Depends(current_user)) -> Identity:
        if user.role not in roles:
            raise Forbidden("INSUFFICIENT_ROLE", f"This action requires one of the roles: {', '.join(roles)}.")
        return user
    return dep


def current_agent(x_agent_key: str | None = Header(default=None), db: Session = Depends(get_db)) -> Identity:
    """Agents authenticate with an API key (header X-Agent-Key)."""
    if not x_agent_key:
        raise Unauthorized("AGENT_KEY_REQUIRED", "Send your agent API key in the X-Agent-Key header.")
    agent = db.scalars(select(Identity).where(Identity.api_key_hash == hash_api_key(x_agent_key), Identity.kind == "AGENT")).first()
    if agent is None or not agent.is_active:
        raise Unauthorized("INVALID_AGENT_KEY", "Unknown or disabled agent key.")
    return agent
