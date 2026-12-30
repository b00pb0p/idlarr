#!/usr/bin/env python3
"""A tracker that moved to a new domain.

The Link field refuses another site, because `host` drives the userscript's
@match and a new url on the old host is a row whose script never runs. That
left a real move (unwalled.cc to unwalled.me, 2026-12-30) with no way through
but hand-editing trackers.yml. /api/move changes the two together.

Run:  .venv/bin/python -m pytest tests/test_move.py -q
"""

import os
import re
import shutil
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

_tmp = tempfile.mkdtemp(prefix="idlarr-move-test-")
os.environ["IDLARR_DB"] = str(Path(_tmp) / "test.db")
os.environ["IDLARR_CONFIG"] = str(Path(__file__).parent / "tests_fixture.yml")
os.environ.setdefault("IDLARR_TOKEN", "test-token")

import app  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402

FIXTURE = Path(__file__).parent / "tests_fixture.yml"
AUTH = {"Authorization": "Bearer test-token"}
NEW = "https://alpha.moved/browse.php"


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    path = tmp_path / "trackers.yml"
    shutil.copy(FIXTURE, path)
    monkeypatch.setattr(app, "CONFIG_PATH", path)
    monkeypatch.setattr(app, "status_url", lambda: "https://idlarr.test")
    app._cfg_cache["data"] = None
    app.init_db()
    with app.db() as conn:
        conn.execute("DELETE FROM state")
        conn.execute("DELETE FROM events")
    yield path
    app._cfg_cache["data"] = None


@pytest.fixture
def client(cfg):
    return TestClient(app.app)


def entries(cfg):
    return {t["id"]: t for t in yaml.safe_load(cfg.read_text())["trackers"]}


def test_link_and_domain_change_together_and_nothing_else_does(cfg, client):
    before = entries(cfg)
    r = client.post("/api/move/alpha", json={"url": NEW})
    assert r.status_code == 200 and r.json()["url"] == NEW
    after = entries(cfg)
    assert (after["alpha"]["url"], after["alpha"]["host"]) == (NEW, "alpha.moved")
    strip = lambda e: {k: v for k, v in e.items() if k not in ("url", "host")}
    assert strip(after["alpha"]) == strip(before["alpha"])
    assert {k: v for k, v in after.items() if k != "alpha"} == \
        {k: v for k, v in before.items() if k != "alpha"}
    assert "FAIL-SAFE PLACEHOLDER" in cfg.read_text(), "comments survive"


def test_an_explicit_host_line_is_replaced_not_duplicated(cfg, client):
    """Add and Import both write `host:`, so most real entries carry one."""
    client.post("/api/move/alpha", json={"url": NEW})
    client.post("/api/move/alpha", json={"url": "https://alpha.again/"})
    text = cfg.read_text()
    assert "alpha.moved" not in text and text.count("alpha.again") == 2
    assert entries(cfg)["alpha"]["host"] == "alpha.again"


def test_the_countdown_carries_over(cfg, client):
    app.record("alpha", "auth", when=datetime.now(timezone.utc) - timedelta(days=12))
    r = client.post("/api/move/alpha", json={"url": NEW}).json()
    assert r["days_since"] == 12


def test_the_script_covers_the_new_domain_and_the_page_says_to_update(cfg, client):
    app.render_userscript("https://idlarr.test")
    assert app.userscript_stale() is None
    client.post("/api/move/alpha", json={"url": NEW})
    assert app.userscript_stale() is not None, "no banner, so nobody updates the script"
    js = app.render_userscript("https://idlarr.test")
    assert "alpha.moved/*" in js and "alpha.example" not in js


def test_reports_about_the_old_domain_are_dropped(cfg, client):
    client.post("/ping", headers=AUTH,
                json={"tracker": "alpha", "kind": "veto", "path": "/my.php"})
    app.set_state("blind_alpha", '{"at": "x"}')
    assert app.veto_for("alpha")
    client.post("/api/move/alpha", json={"url": NEW})
    assert not app.veto_for("alpha") and not app.get_state("blind_alpha", "")


def test_moving_onto_another_tracker_is_refused(cfg, client):
    before = cfg.read_text()
    r = client.post("/api/move/alpha", json={"url": "https://www.beta.example/"})
    assert r.status_code == 409 and "Beta Tracker" in r.json()["detail"]
    assert cfg.read_text() == before


@pytest.mark.parametrize("bad", [
    "", "javascript:alert(1)", "file:///etc/passwd", "ftp://alpha.moved/", "https://", "https:///x",
    "https://nodot/", "https://a.b\n// @match *://*/*", "https://*.com/", "https://a.b?x"])
def test_an_unusable_url_writes_nothing(cfg, client, bad):
    before = cfg.read_text()
    assert client.post("/api/move/alpha", json={"url": bad}).status_code == 400
    assert cfg.read_text() == before


def test_unknown_tracker(client):
    assert client.post("/api/move/nope", json={"url": NEW}).status_code == 404


def test_the_drawer_offers_it_on_the_refusal_it_actually_gets(cfg, client):
    """The offer keys on the refusal's wording, so the two are checked against
    each other rather than each against a copy here."""
    detail = client.post("/api/limit/alpha", json={"url": NEW}).json()["detail"]
    js = "\n".join(re.findall(r"<script>(.*?)</script>", client.get("/").text, re.S))
    i = js.index("post('/api/move/'+d.id,{url:to})")
    pat = re.findall(r"if\(!/(.*?)/\.test\(e\.message\)\)return", js[:i])[-1]
    assert re.search(pat, detail)
