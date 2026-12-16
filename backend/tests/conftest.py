import hashlib
import os
import tempfile
import uuid
from datetime import datetime, timedelta, timezone

import pytest

TEST_URL = os.environ.get("SENTINELX_TEST_DATABASE_URL",
                          "postgresql+psycopg://sentinelx:sentinelx@localhost:5432/sentinelx_test")
os.environ["SENTINELX_DATABASE_URL"] = TEST_URL
os.environ["SENTINELX_ENV"] = "test"
os.environ.setdefault("SENTINELX_REDIS_URL", "redis://localhost:6379/15")
os.environ["SENTINELX_BUS"] = "inline"
os.environ["SENTINELX_MODEL_DIR"] = tempfile.mkdtemp(prefix="sx-models-")

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from sqlalchemy import create_engine, select  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.core.rbac import seed_rbac  # noqa: E402
from app.models import DetectionRule, Organization, Role, SecuritySource, User  # noqa: E402
from app.models.base import RuleType, Severity, SourceType  # noqa: E402

HERE = os.path.dirname(os.path.dirname(__file__))
PASSWORD = "Str0ng!Passw0rd#"


@pytest.fixture(scope="session")
def engine():
    cfg = Config(os.path.join(HERE, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(HERE, "alembic"))
    cfg.attributes["url"] = TEST_URL
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")       # tests run against the real migrations, not create_all()
    eng = create_engine(TEST_URL)
    with Session(eng) as s:
        seed_rbac(s)
    from app.core.deps import get_redis
    get_redis().flushdb()
    yield eng
    eng.dispose()


@pytest.fixture
def db(engine):
    """Schema tests: a transaction rolled back after each test."""
    conn = engine.connect()
    trans = conn.begin()
    session = Session(bind=conn, join_transaction_mode="create_savepoint")
    yield session
    session.close()
    trans.rollback()
    conn.close()


def sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


@pytest.fixture
def org(db):
    o = Organization(name="Acme SOC", slug=f"acme-{uuid.uuid4().hex[:6]}")
    db.add(o)
    db.flush()
    return o


@pytest.fixture
def analyst(db, org):
    role = db.scalar(select(Role).where(Role.name == "soc_analyst"))
    u = User(organization_id=org.id, email="ana@acme.example", full_name="Ana Analyst",
             password_hash="$argon2id$placeholder", role_id=role.id)
    db.add(u)
    db.flush()
    return u


@pytest.fixture
def source(db, org):
    s = SecuritySource(organization_id=org.id, name="lab-auth", source_type=SourceType.LINUX_AUTH,
                       ingest_key_hash=sha(uuid.uuid4().hex))
    db.add(s)
    db.flush()
    return s


@pytest.fixture
def rule(db, org):
    r = DetectionRule(organization_id=org.id, key="auth.bruteforce.v1", name="Brute-force-like logins",
                      rule_type=RuleType.THRESHOLD, severity=Severity.HIGH,
                      definition={"match": {"action": "login_failed"}, "group_by": "src_ip", "window_seconds": 300,
                                  "threshold": 10})
    db.add(r)
    db.flush()
    return r


NOW = datetime.now(timezone.utc)
LATER = NOW + timedelta(days=7)


# ---------------------------------------------------------------- API-level fixtures
class Ctx:
    """A freshly registered organization with one user per role and helpers."""

    def __init__(self, client, slug):
        self.c, self.slug, self.tokens, self.users = client, slug, {}, {}

    def login(self, email, password=PASSWORD):
        r = self.c.post("/api/v1/auth/login", json={"organization": self.slug, "email": email, "password": password})
        return r

    def h(self, role="super_admin") -> dict:
        return {"Authorization": f"Bearer {self.tokens[role]}"}

    def source(self, source_type: str, name: str | None = None, hostname: str | None = None) -> tuple[str, str]:
        r = self.c.post("/api/v1/admin/sources", headers=self.h(), json={
            "name": name or f"{source_type}-{uuid.uuid4().hex[:4]}", "source_type": source_type, "hostname": hostname})
        assert r.status_code == 201, r.text
        return r.json()["id"], r.json()["ingest_key"]

    def ingest(self, key: str, events: list, origin: str = "synthetic") -> dict:
        r = self.c.post("/api/v1/ingest/events", headers={"X-Source-Key": key}, json={"events": events, "origin": origin})
        assert r.status_code == 202, r.text
        return r.json()

    def alerts(self, **params) -> list[dict]:
        r = self.c.get("/api/v1/alerts", headers=self.h(), params={"limit": 200, **params})
        assert r.status_code == 200, r.text
        return r.json()["items"]


@pytest.fixture(scope="session")
def client(engine):
    from fastapi.testclient import TestClient

    from app.bus import InlineBus, set_bus
    from app.pipeline import register_handlers
    bus = InlineBus(retry_delays=[0, 0, 0])
    register_handlers(bus)
    set_bus(bus)
    from app.main import app
    with TestClient(app) as c:
        yield c


@pytest.fixture
def ctx(client) -> Ctx:
    slug = f"t-{uuid.uuid4().hex[:8]}"
    r = client.post("/api/v1/auth/register", json={"organization_name": "Test SOC", "organization_slug": slug,
                                                   "email": f"root@{slug}.example.com", "full_name": "Root Admin",
                                                   "password": PASSWORD})
    assert r.status_code == 201, r.text
    c = Ctx(client, slug)
    c.tokens["super_admin"] = c.login(f"root@{slug}.example.com").json()["access_token"]
    for role in ("security_admin", "soc_analyst", "security_investigator", "read_only_auditor"):
        email = f"{role}@{slug}.example.com"
        r = client.post("/api/v1/admin/users", headers=c.h(), json={"email": email, "full_name": role.title(),
                                                                    "role": role, "password": PASSWORD})
        assert r.status_code == 201, r.text
        c.users[role] = r.json()["id"]
        c.tokens[role] = c.login(email).json()["access_token"]
    from app.services.detection import invalidate_rules
    invalidate_rules()
    return c


def ts(minutes_ago: float = 0, seconds: float = 0) -> datetime:
    return datetime.now(timezone.utc) - timedelta(minutes=minutes_ago) + timedelta(seconds=seconds)


def sshd(t: datetime, ok: bool, user: str, ip: str, port: int = 50000, host: str = "web01") -> str:
    verb = "Accepted password" if ok else "Failed password"
    return f"{t:%b} {t.day:>2} {t:%H:%M:%S} {host} sshd[1234]: {verb} for {user} from {ip} port {port} ssh2"
