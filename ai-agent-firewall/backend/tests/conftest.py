"""Test setup. Tests run against a REAL PostgreSQL database that must be named "*_test"
(it is wiped before every test). The schema is created by running the real Alembic migrations."""
import os
import subprocess
import sys
from pathlib import Path

import pytest
from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
_env = {**dotenv_values(ROOT / ".env"), **os.environ}
TEST_URL = _env.get("TEST_DATABASE_URL")
if not TEST_URL or not TEST_URL.split("/")[-1].split("?")[0].endswith("_test"):
    pytest.exit("Set TEST_DATABASE_URL to a PostgreSQL URL whose database name ends with '_test' (see README).", returncode=2)
os.environ["DATABASE_URL"] = TEST_URL                      # never point tests at the dev database
os.environ.setdefault("SECRET_KEY", _env.get("SECRET_KEY") or "test-secret-key-0123456789-abcdefghijklmnop")
os.environ.setdefault("DEMO_PASSWORD", _env.get("DEMO_PASSWORD") or "TestPass#2026")
os.environ.setdefault("DEMO_AGENT_API_KEY", _env.get("DEMO_AGENT_API_KEY") or "test-agent-key-0123456789")
os.environ["APP_ENV"] = "test"

from sqlalchemy import text  # noqa: E402

from app.core import clock  # noqa: E402
from app.db import session as dbsession  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.seed import seed  # noqa: E402
from app.models import Identity  # noqa: E402
from app.services.tasks import create_task  # noqa: E402

PASSWORD = os.environ["DEMO_PASSWORD"]
AGENT_KEY = os.environ["DEMO_AGENT_API_KEY"]


@pytest.fixture(scope="session", autouse=True)
def migrated():
    r = subprocess.run([sys.executable, "-m", "alembic", "-x", f"url={TEST_URL}", "upgrade", "head"], cwd=BACKEND, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    dbsession.configure(TEST_URL)


@pytest.fixture(autouse=True)
def clean_db(migrated):
    clock.reset()
    tables = ", ".join(t.name for t in Base.metadata.sorted_tables)
    with dbsession.get_engine().begin() as c:
        c.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
    with dbsession.new_session() as s:
        seed(s)
    yield
    clock.reset()


@pytest.fixture
def db():
    s = dbsession.new_session()
    yield s
    s.close()


def ident(db, name: str) -> Identity:
    return db.query(Identity).filter(Identity.username == name).one()


@pytest.fixture
def alice(db): return ident(db, "alice")
@pytest.fixture
def bob(db): return ident(db, "bob")
@pytest.fixture
def rita(db): return ident(db, "rita")
@pytest.fixture
def adam(db): return ident(db, "adam")
@pytest.fixture
def agent(db): return ident(db, "agent-assistant")
@pytest.fixture
def readonly_agent(db): return ident(db, "agent-readonly")


@pytest.fixture
def make_task(db, alice):
    def _mk(ops, res, dests=(), cls="PUBLIC", user=None, agent_name="agent-assistant"):
        return create_task(db, user or alice, description="Test task for security checks", agent_username=agent_name,
                           permitted_operations=list(ops), permitted_resources=list(res), permitted_destinations=list(dests), max_classification=cls)
    return _mk


@pytest.fixture
def client():
    from fastapi.testclient import TestClient
    from app.main import app
    return TestClient(app)


@pytest.fixture
def login(client):
    def _login(username: str) -> dict:
        r = client.post("/api/auth/login", json={"username": username, "password": PASSWORD})
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['access_token']}"}
    return _login


@pytest.fixture
def agent_headers():
    return {"X-Agent-Key": AGENT_KEY}
