#!/usr/bin/env python3
"""Alerts say what changed, and can be muted until something does.

Every daily check used to push every tracker that needed attention, with no
memory of what it had already said. A 365-day tracker sits in `due` from day
237 to day 351, about 114 identical pushes; an expired tracker on a dead site
alerted daily with no way to stop it. Reported 2026-12-04.

Run:  .venv/bin/python -m pytest tests/test_alert_repeat.py -q
"""

import asyncio
import json
import os
import re
import shutil
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

_tmp = tempfile.mkdtemp(prefix="idlarr-repeat-test-")
os.environ["IDLARR_DB"] = str(Path(_tmp) / "test.db")
os.environ["IDLARR_CONFIG"] = str(Path(__file__).parent / "tests_fixture.yml")
os.environ.setdefault("IDLARR_TOKEN", "test-token")

import app  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402

FIXTURE = Path(__file__).parent / "tests_fixture.yml"
AUTH = {"Authorization": "Bearer test-token"}


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    path = tmp_path / "trackers.yml"
    shutil.copy(FIXTURE, path)
    monkeypatch.setattr(app, "CONFIG_PATH", path)
    monkeypatch.setattr(app, "backup_db", lambda today: None)
    app._cfg_cache["data"] = None
    app.init_db()
    with app.db() as conn:
        conn.execute("DELETE FROM state")
        conn.execute("DELETE FROM events")
    yield path
    app._cfg_cache["data"] = None


@pytest.fixture
def pushes(monkeypatch):
    """Captures what would be pushed. `ok` decides whether the send succeeds."""
    log = {"sent": [], "ok": True}
    monkeypatch.setattr(app, "notify_urls", lambda: ["json://test"])
    def fake(title, body, priority):
        log["sent"].append(body)
        return log["ok"], "" if log["ok"] else "refused"
    monkeypatch.setattr(app, "dispatch", fake)
    return log


def auth_ago(tid, days, source="userscript"):
    ts = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    with app.db() as conn:
        conn.execute("INSERT INTO events (tracker_id, kind, ts, source) VALUES (?,?,?,?)",
                     (tid, "auth", ts, source))


def only(cfg, tid, limit=None):
    """Keep one tracker, so a run's message is about it alone."""
    d = yaml.safe_load(cfg.read_text())
    d["trackers"] = [t for t in d["trackers"] if t["id"] == tid]
    if limit:
        d["trackers"][0]["inactivity_days"] = limit
    cfg.write_text(yaml.safe_dump(d))
    app._cfg_cache["data"] = None


def day(n):
    return (datetime(2026, 12, 1) + timedelta(days=n)).date().isoformat()


def run(n):
    """One daily check, on day n of a fixed calendar."""
    return asyncio.run(app.run_daily_check(day(n)))


def state(tid="alpha"):
    return next(r for r in app.statuses() if r["id"] == tid)


# ------------------------------------------------------------------ repetition

def test_a_steady_due_tracker_is_pushed_once_then_weekly(cfg, pushes):
    only(cfg, "alpha", limit=365)
    auth_ago("alpha", 250)
    assert state()["state"] == "due"
    for n in range(15):
        run(n)
    assert len(pushes["sent"]) == 3, \
        f"{len(pushes['sent'])} pushes over 15 days in one unchanged state; want days 0, 7, 14"


def test_a_change_of_state_is_pushed_at_once(cfg, pushes):
    only(cfg, "alpha", limit=365)
    auth_ago("alpha", 250)
    run(0)
    run(1)
    assert len(pushes["sent"]) == 1
    with app.db() as conn:
        conn.execute("DELETE FROM events")
    auth_ago("alpha", 355)                     # now warn
    run(2)
    assert len(pushes["sent"]) == 2, "moving from due to warn waited for the weekly repeat"


@pytest.mark.parametrize("days,want", [(28, "critical"), (40, "expired")])
def test_urgent_states_still_repeat_daily(cfg, pushes, days, want):
    only(cfg, "alpha")
    auth_ago("alpha", days)
    assert state()["state"] == want
    for n in range(4):
        run(n)
    assert len(pushes["sent"]) == 4


def test_a_failed_push_is_retried_the_next_day(cfg, pushes):
    """Recording a refused send would hold the retry back as a repeat of a
    message that never arrived."""
    only(cfg, "alpha", limit=365)
    auth_ago("alpha", 250)
    pushes["ok"] = False
    run(0)
    pushes["ok"] = True
    run(1)
    assert len(pushes["sent"]) == 2 and app.alerted_for("alpha")["on"] == day(1)


def test_leaving_and_returning_to_a_state_counts_as_a_change(cfg, pushes):
    only(cfg, "alpha", limit=365)
    auth_ago("alpha", 250)
    run(0)
    auth_ago("alpha", 0)                       # logged in: ok
    run(1)
    assert app.alerted_for("alpha") is None, "a tracker that stopped alerting was not forgotten"
    with app.db() as conn:
        conn.execute("DELETE FROM events")
    auth_ago("alpha", 250)                     # due again
    run(2)
    assert len(pushes["sent"]) == 2


def test_a_corrupt_record_costs_a_duplicate_not_a_silence(cfg, pushes):
    only(cfg, "alpha", limit=365)
    auth_ago("alpha", 250)
    app.set_state("alerted_alpha", json.dumps({"state": "due", "on": "garbage"}))
    run(0)
    assert len(pushes["sent"]) == 1


def test_a_held_back_day_says_so(cfg, pushes):
    """"nothing due" on a day with a tracker in `due` would read as a bug."""
    only(cfg, "alpha", limit=365)
    auth_ago("alpha", 250)
    run(0)
    run(1)
    detail = json.loads(app.get_state("act_alert"))["detail"]
    assert "1 repeat(s) held back" in detail, detail


# ------------------------------------------------------------------------ mute

@pytest.fixture
def client(cfg):
    return TestClient(app.app)


def test_a_muted_tracker_is_not_pushed(cfg, pushes, client):
    only(cfg, "alpha")
    auth_ago("alpha", 40)                      # expired, urgent
    r = client.post("/api/mute/alpha", json={"mute": True})
    assert r.status_code == 200 and r.json()["muted"] is True
    for n in range(3):
        run(n)
    assert pushes["sent"] == []


def test_a_mute_lapses_when_the_state_changes(cfg, pushes, client):
    """Keyed on the state it was muted in. Logging in clears it outright."""
    only(cfg, "alpha")
    auth_ago("alpha", 40)
    client.post("/api/mute/alpha", json={"mute": True})
    client.post("/ping", headers=AUTH, json={"tracker": "alpha", "kind": "auth"})
    assert app.mute_for("alpha") is None
    with app.db() as conn:
        conn.execute("DELETE FROM events")
    auth_ago("alpha", 40)                      # expired again, much later
    run(0)
    assert len(pushes["sent"]) == 1, "an old mute silenced a new expiry"


def test_a_stale_mute_cannot_silence_a_return_to_that_state(cfg, pushes):
    """Muted in `due`, moved on to `warn` without a login: the daily check
    drops the mute, so coming back to `due` later is not silenced."""
    only(cfg, "alpha", limit=365)
    auth_ago("alpha", 250)
    app.set_state("mute_alpha", json.dumps({"state": "due", "at": "x"}))
    with app.db() as conn:
        conn.execute("DELETE FROM events")
    auth_ago("alpha", 355)                     # warn
    run(0)
    assert app.mute_for("alpha") is None
    assert len(pushes["sent"]) == 1, "a mute from another state silenced this one"


def test_a_manual_mark_clears_it(cfg, client):
    only(cfg, "alpha")
    auth_ago("alpha", 40)
    client.post("/api/mute/alpha", json={"mute": True})
    client.post("/api/mark/alpha", follow_redirects=False)
    assert app.mute_for("alpha") is None


def test_only_an_alerting_tracker_can_be_muted(cfg, client):
    """A mute on an `ok` row would wait silently for the first alert."""
    only(cfg, "alpha")
    auth_ago("alpha", 1)
    assert client.post("/api/mute/alpha", json={"mute": True}).status_code == 400
    assert app.mute_for("alpha") is None
    assert client.post("/api/mute/nope", json={"mute": True}).status_code == 404


def test_unmute(cfg, client):
    only(cfg, "alpha")
    auth_ago("alpha", 40)
    client.post("/api/mute/alpha", json={"mute": True})
    r = client.post("/api/mute/alpha", json={"mute": False})
    assert r.json()["muted"] is False and app.mute_for("alpha") is None


def test_it_needs_the_ui_login(cfg, client):
    client.post("/api/auth", json={"method": "forms", "username": "u",
                                   "password": "correct-horse", "current_password": ""})
    anon = TestClient(app.app)
    assert anon.post("/api/mute/alpha", json={"mute": True}).status_code == 401
    assert anon.post("/api/mute/alpha", json={"mute": True},
                     headers={"X-Api-Key": app.api_key()}).status_code == 401


def test_the_row_shows_it_and_the_drawer_offers_it(cfg, client):
    only(cfg, "alpha")
    auth_ago("alpha", 40)
    client.post("/api/mute/alpha", json={"mute": True})
    page = client.get("/").text
    row = re.search(r'<tr class="row" id="t-alpha".*?</tr>', page, re.S).group(0)
    assert 'class="muted"' in row
    js = "\n".join(re.findall(r"<script>(.*?)</script>", page, re.S))
    assert "(d.alerting||d.muted)?'<button class=\"lk mute" in js
    paint = js[js.index("function paint("):js.index("function drawer(")]
    assert "if(mq&&!d.muted)mq.remove()" in paint and "if(!mq&&d.muted)" in paint


# -------------------------------------------------------------------- keyboard

def test_rows_can_be_reached_and_opened_from_the_keyboard(cfg, client):
    page = client.get("/").text
    rows = re.findall(r'<tr class="row"[^>]*>', page)
    assert rows and all('tabindex="0"' in r and 'aria-expanded="false"' in r for r in rows)
    js = "\n".join(re.findall(r"<script>(.*?)</script>", page, re.S))
    assert re.search(r"e\.key==='Enter'\|\|e\.key===' '\)&&e\.target\.matches\('tr\.row'\)", js), \
        "Enter and Space must act on the row itself, not on fields inside the drawer"
    assert "attributeFilter:['class']" in js and "aria-expanded" in js
    css = re.search(r"<style>(.*?)</style>", page, re.S).group(1)
    assert "tr.row:focus-visible{" in css, "focus would be invisible"
