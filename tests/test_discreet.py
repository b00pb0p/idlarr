#!/usr/bin/env python3
"""Discreet trackers: kept out of anything that leaves the signed-in page.

A push lands on a lock screen, a calendar event sits in a widget for days, and
a dashboard tile hangs on a wall. Any of them can name a tracker you would
rather nobody saw over your shoulder. A discreet tracker goes out under an
alias, or a numbered "Private tracker", with its link, notes and id removed.
One switch in General does it for every tracker. Suggested 2026-12-04.

The tests check for the real name, host and id ANYWHERE in the output, not
for the alias being present: the failure that matters is a leak, and a leak
can come from a field nobody thought to mask.

Run:  .venv/bin/python -m pytest tests/test_discreet.py -q
"""

import os
import re
import shutil
import tempfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

_tmp = tempfile.mkdtemp(prefix="idlarr-discreet-test-")
os.environ["IDLARR_DB"] = str(Path(_tmp) / "test.db")
os.environ["IDLARR_CONFIG"] = str(Path(__file__).parent / "tests_fixture.yml")
os.environ.setdefault("IDLARR_TOKEN", "test-token")

import app  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402

FIXTURE = Path(__file__).parent / "tests_fixture.yml"
# Everything that identifies gamma. "gamma" alone covers the id, the name
# ("Gamma Tracker") and the host (gamma.example).
SECRET = re.compile(r"gamma|lost this one", re.I)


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


def set_tracker(cfg, tid, **fields):
    d = yaml.safe_load(cfg.read_text())
    for t in d["trackers"]:
        if t["id"] == tid:
            t.update(fields)
    cfg.write_text(yaml.safe_dump(d))
    app._cfg_cache["data"] = None


def set_default(cfg, **fields):
    d = yaml.safe_load(cfg.read_text())
    d["defaults"].update(fields)
    cfg.write_text(yaml.safe_dump(d))
    app._cfg_cache["data"] = None


def ago(tid, days):
    app.record(tid, "auth", when=datetime.now(timezone.utc) - timedelta(days=days))


@pytest.fixture
def gamma_alerting(cfg):
    ago("gamma", 27)          # critical: in the push, the calendar and the heartbeat
    ago("alpha", 27)          # critical too, and NOT discreet
    return cfg


# --------------------------------------------------------- everything outward

def outputs(client):
    rows = app.statuses()
    push = app.build_notification(rows)
    return {
        "push": push["title"] + "\n" + push["body"],
        "heartbeat": app.heartbeat_body(rows, 7),
        "calendar": client.get("/calendar.ics").text.replace("\r\n ", ""),
        "summary": client.get("/api/summary").text,
    }


def test_a_discreet_tracker_leaks_nowhere(gamma_alerting, client):
    set_tracker(gamma_alerting, "gamma", discreet=True)
    for where, text in outputs(client).items():
        assert not SECRET.search(text), f"gamma leaks into the {where}: {SECRET.search(text)}"
        assert "Private tracker" in text or where == "summary", where
    # and the others are untouched
    assert "Alpha Tracker" in outputs(client)["push"]


def test_without_it_the_name_goes_out_as_before(gamma_alerting, client):
    assert "Gamma Tracker" in outputs(client)["push"]


def test_the_single_tracker_title_is_masked_too(cfg, client):
    """With one tracker alerting the push TITLE is that tracker's name, and the
    title is the part a lock screen shows."""
    ago("gamma", 27)
    set_tracker(cfg, "gamma", discreet=True)
    push = app.build_notification(app.statuses())
    assert push["title"].startswith("Private tracker -- ")


def test_the_alias_is_used_when_set(gamma_alerting, client):
    set_tracker(gamma_alerting, "gamma", discreet=True, alias="Book club")
    out = outputs(client)
    assert "Book club" in out["push"] and "Book club" in out["calendar"]


def test_several_without_an_alias_are_told_apart(gamma_alerting, client):
    set_tracker(gamma_alerting, "alpha", discreet=True)
    set_tracker(gamma_alerting, "gamma", discreet=True)
    push = outputs(client)["push"]
    assert "Private tracker 1" in push and "Private tracker 2" in push


def test_the_global_switch_covers_every_tracker(gamma_alerting, client):
    set_default(gamma_alerting, discreet_all=True)
    for where, text in outputs(client).items():
        assert not re.search(r"Alpha|Gamma", text), where


def test_a_tracker_switched_off_cannot_escape_the_global_switch(gamma_alerting, client):
    """Separate keys on purpose. Under one name, the defaults block merges into
    every tracker and a tracker's own `discreet: false` would win."""
    set_default(gamma_alerting, discreet_all=True)
    set_tracker(gamma_alerting, "gamma", discreet=False)
    assert not SECRET.search(outputs(client)["push"])


def test_the_calendar_uid_does_not_carry_the_id(gamma_alerting, client):
    set_tracker(gamma_alerting, "gamma", discreet=True)
    uids = re.findall(r"UID:(\S+)", client.get("/calendar.ics").text)
    assert uids and not any("gamma" in u for u in uids)
    # stable, so a subscribed calendar moves the event rather than duplicating it
    assert uids == re.findall(r"UID:(\S+)", client.get("/calendar.ics").text)


def test_the_status_page_still_shows_the_real_name(gamma_alerting, client):
    set_tracker(gamma_alerting, "gamma", discreet=True)
    assert "Gamma Tracker" in client.get("/").text
    row = next(r for r in client.get("/api/status").json() if r["id"] == "gamma")
    assert row["name"] == "Gamma Tracker" and row["shown_as"] == "Private tracker"


# ------------------------------------------------------------------- saving

def test_per_tracker_switch_and_alias_save(cfg, client):
    r = client.post("/api/limit/gamma", json={"discreet": True, "alias": "Book\nclub " + "x" * 60})
    assert r.status_code == 200
    body = r.json()
    assert body["discreet"] is True
    assert "\n" not in body["alias"] and len(body["alias"]) <= 40
    assert body["shown_as"] == body["alias"]
    entry = next(t for t in yaml.safe_load(cfg.read_text())["trackers"] if t["id"] == "gamma")
    assert entry["discreet"] is True
    assert "FAIL-SAFE PLACEHOLDER" in cfg.read_text(), "the surgical write kept comments"


def test_global_switch_saves_as_a_real_boolean(cfg, client):
    assert client.post("/api/settings", json={"discreet_all": True}).status_code == 200
    assert yaml.safe_load(cfg.read_text())["defaults"]["discreet_all"] is True
    assert app.load_config()["discreet_all"] is True
    client.post("/api/settings", json={"discreet_all": False})
    assert app.load_config()["discreet_all"] is False


# -------------------------------------------------------------------- page

def script(page):
    return "\n".join(re.findall(r"<script>(.*?)</script>", page, re.S))


def test_the_drawer_and_settings_offer_it(client):
    page = client.get("/").text
    js = script(page)
    assert "'<button class=\"lk dsc'" in js and "'<input class=\"als" in js
    assert "post('/api/limit/'+d.id,{discreet:next})" in js
    assert "post('/api/limit/'+d.id,{alias:als.value})" in js
    assert 'id="setDisc"' in page
    assert "discreet_all:document.getElementById('setDisc').value==='1'" in js


def test_drawer_toggles_read_the_row_not_a_button_class(client):
    """Confirm and Immune read an `on` class the drawer stopped drawing on
    2026-08-04, so Immune could not be switched off and Confirm took two
    clicks. Discreet copies their shape, so all three are pinned."""
    js = script(client.get("/").text)
    drawer = js[js.index("function drawer("):]
    assert "classList.contains('on')" not in drawer
    assert "verified:!cur" in drawer and "const cur=JSON.parse(tr.dataset.row).verified" in drawer
    assert "const next=!JSON.parse(tr.dataset.row).immune" in drawer
    assert "const next=!JSON.parse(tr.dataset.row).discreet" in drawer
