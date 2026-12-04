#!/usr/bin/env python3
"""The alert schedule, the calendar feed built from it, and the heartbeat.

The drawer's "alert schedule" used to be computed in the page's JavaScript.
A calendar feed and a heartbeat summary need the same dates on the server, and
two copies of a threshold ladder drift, so alert_schedule() is now the one
definition and the page renders what it returns. The test that matters most
here is the SWEEP: it does not trust alert_schedule() and evaluate() to agree,
it walks a countdown forward day by day and checks the state really changes
on the date the schedule printed.

Run:  .venv/bin/python -m pytest tests/test_schedule.py -q
"""

import os
import re
import shutil
import tempfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

_tmp = tempfile.mkdtemp(prefix="idlarr-schedule-test-")
os.environ["IDLARR_DB"] = str(Path(_tmp) / "test.db")
os.environ["IDLARR_CONFIG"] = str(Path(__file__).parent / "tests_fixture.yml")
os.environ.setdefault("IDLARR_TOKEN", "test-token")

import app  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402

FIXTURE = Path(__file__).parent / "tests_fixture.yml"


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    path = tmp_path / "trackers.yml"
    shutil.copy(FIXTURE, path)
    monkeypatch.setattr(app, "CONFIG_PATH", path)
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


def tracker(tid):
    return next(t for t in app.load_config()["trackers"] if t["id"] == tid)


def auth_at(tid, when):
    app.record(tid, "auth", when=when)


def sign_in_required():
    app.set_state("auth_method", "forms")
    app.set_state("auth_hash", app.hash_password("x" * 10))


# ------------------------------------------------------------ the one rule

@pytest.mark.parametrize("limit", [14, 20, 30, 42, 43, 60, 90, 100, 180, 365])
@pytest.mark.parametrize("pct", [0.5, 0.55, 0.65, 0.7, 0.8])
def test_every_printed_date_is_the_day_the_state_really_changes(cfg, limit, pct):
    """Walk a fresh countdown forward one day at a time through evaluate()
    and record the first day each state appears. The schedule computed on
    day 0 must name exactly those days. 100 and 0.55 are in the lists on
    purpose: 0.55 * 100 is 55.00000000000001 in floating point, so `due`
    arrives on day 56, and a schedule that rounded "correctly" would be a day
    early. 42 is there because due and warn tie on day 28."""
    set_tracker(cfg, "alpha", inactivity_days=limit, alert_at_pct=pct)
    tz = app.local_tz()
    t0 = datetime(2026, 3, 2, 10, 0, tzinfo=tz)          # no DST edge nearby
    auth_at("alpha", t0)
    t = tracker("alpha")
    day0 = app.evaluate(t, now=t0 + timedelta(hours=2))
    sched = {e["rung"]: e for e in app.alert_schedule(day0)}

    first = {}
    for k in range(0, limit + 3):
        st = app.evaluate(t, now=t0 + timedelta(days=k, hours=2))["state"]
        first.setdefault(st, k)

    for rung, e in sched.items():
        if e["never"]:
            assert rung == "due" and "due" not in first, \
                f"says due never fires, but it did on day {first.get('due')}"
        else:
            assert first.get(rung) == e["in_days"], \
                f"{rung}: schedule says day {e['in_days']}, state changed on day {first.get(rung)}"
    for st in ("warn", "critical", "expired"):
        assert st in sched or any(first.get(st) == e["in_days"] for e in sched.values()), \
            f"{st} happened on day {first.get(st)} and the schedule has no event for it"


def test_immune_is_never_scheduled_even_with_a_countdown():
    """evaluate() gives an immune row no countdown today, so this guard is
    defensive; pinned directly so it stays when that changes."""
    row = {"immune": True, "days_left": 9, "days_since": 21,
           "inactivity_days": 30, "alert_at_pct": 0.65}
    assert app.alert_schedule(row) == []


def test_an_immune_or_unseen_tracker_has_no_schedule(cfg):
    set_tracker(cfg, "alpha", immune=True)
    auth_at("alpha", datetime.now(timezone.utc))
    assert app.alert_schedule(app.evaluate(tracker("alpha"))) == []
    assert app.alert_schedule(app.evaluate(tracker("beta"))) == []      # no auth ever


def test_the_page_renders_the_server_schedule_and_computes_none(client):
    page = client.get("/").text
    js = "\n".join(re.findall(r"<script>(.*?)</script>", page, re.S))
    body = js[js.index("function schedule(d)"):js.index("function paint(")]
    assert "d.schedule" in body
    # the thresholds must not come back as a second copy in the page
    for leftover in ("left-14", "left-5", "alert_at_pct", "Math.ceil"):
        assert leftover not in body, f"the page computes {leftover} again"


def test_status_rows_carry_it(cfg, client):
    auth_at("alpha", datetime.now(timezone.utc) - timedelta(days=3))
    row = next(r for r in client.get("/api/status").json() if r["id"] == "alpha")
    assert [e["rung"] for e in row["schedule"]] == ["due", "warn", "critical", "expired"]


# ---------------------------------------------------------------- calendar

def test_the_feed_needs_the_read_key_once_a_login_exists(cfg, client):
    sign_in_required()
    assert client.get("/calendar.ics").status_code == 401
    r = client.get(f"/calendar.ics?apikey={app.api_key()}")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/calendar")
    # never the userscript token: that one writes events
    assert client.get("/calendar.ics?apikey=test-token").status_code == 401


def test_one_event_per_future_rung_none_for_the_past(cfg, client):
    auth_at("alpha", datetime.now(timezone.utc) - timedelta(days=20))   # due today-ish
    auth_at("beta", datetime.now(timezone.utc) - timedelta(days=40))    # expired
    set_tracker(cfg, "gamma", immune=True)
    auth_at("gamma", datetime.now(timezone.utc))
    ics = client.get("/calendar.ics").text
    uids = re.findall(r"UID:(\S+)", ics)
    assert sorted(u for u in uids if u.startswith("alpha-")) == \
        ["alpha-critical@idlarr", "alpha-expired@idlarr"]   # warn passed 4 days ago
    assert not any(u.startswith(("beta-", "gamma-")) for u in uids)
    assert ics.count("BEGIN:VEVENT") == ics.count("END:VEVENT") == len(uids)


def test_a_login_moves_an_event_rather_than_adding_one(cfg, client):
    """The UID is tracker plus rung, not the date. Keyed on the date, every
    login would leave the old event in a subscribed calendar next to the new."""
    auth_at("alpha", datetime.now(timezone.utc) - timedelta(days=10))
    before = dict(re.findall(r"UID:(\S+)\r\nDTSTAMP:\S+\r\nDTSTART;VALUE=DATE:(\d+)",
                             client.get("/calendar.ics").text))
    auth_at("alpha", datetime.now(timezone.utc))
    after = dict(re.findall(r"UID:(\S+)\r\nDTSTAMP:\S+\r\nDTSTART;VALUE=DATE:(\d+)",
                            client.get("/calendar.ics").text))
    assert set(before) == set(after)
    assert all(after[u] > before[u] for u in before)


def test_dates_are_counted_from_the_local_day():
    row = {"id": "x", "name": "X", "url": "", "immune": False, "days_left": 9,
           "days_since": 21, "inactivity_days": 30, "alert_at_pct": 0.65}
    ics = app.calendar_ics([row], date(2026, 12, 31), datetime(2026, 12, 31, tzinfo=timezone.utc))
    assert "DTSTART;VALUE=DATE:20270104" in ics            # critical, in 4 days
    assert "DTEND;VALUE=DATE:20270105" in ics


def test_text_is_escaped_and_long_lines_fold_by_octet():
    row = {"id": "x", "name": "Ünïcødé, Tracker; with\nnewline " + "é" * 60,
           "url": "", "immune": False, "days_left": 9, "days_since": 21,
           "inactivity_days": 30, "alert_at_pct": 0.65}
    ics = app.calendar_ics([row], date(2026, 1, 1), datetime(2026, 1, 1, tzinfo=timezone.utc))
    assert ics.endswith("\r\n") and "\n" not in ics.replace("\r\n", "")
    for line in ics.split("\r\n"):
        assert len(line.encode("utf-8")) <= 75, line
    # 61 characters but 101 bytes: short enough to skip a CHARACTER count
    short = dict(row, name="é" * 40)
    ics2 = app.calendar_ics([short], date(2026, 1, 1), datetime(2026, 1, 1, tzinfo=timezone.utc))
    assert all(len(x.encode("utf-8")) <= 75 for x in ics2.split("\r\n"))
    unfolded = ics.replace("\r\n ", "")
    summary = re.search(r"SUMMARY:(.*?)\r\n", unfolded).group(1)
    assert "Ünïcødé\\, Tracker\\; with\\nnewline" in summary
    assert unfolded.encode("utf-8").decode("utf-8")      # no split characters


def test_settings_offers_the_link_built_from_the_current_key(client):
    page = client.get("/").text
    assert 'id="calcopy"' in page
    js = "\n".join(re.findall(r"<script>(.*?)</script>", page, re.S))
    handler = js[js.index("calcopy.addEventListener"):]
    handler = handler[:handler.index("});")]
    # read at click time, so Regenerate cannot leave a stale link behind
    assert "'/calendar.ics?apikey='+encodeURIComponent(apik.value)" in handler


# --------------------------------------------------------------- heartbeat

def test_heartbeat_counts_what_an_alert_would_be_about(cfg, client):
    now = datetime.now(timezone.utc)
    auth_at("alpha", now - timedelta(days=40))     # expired
    auth_at("beta", now - timedelta(days=40))      # expired, muted below
    auth_at("gamma", now - timedelta(days=27))     # critical
    client.post("/api/mute/beta", json={"mute": True})
    body = app.heartbeat_body(app.statuses(), 7)
    assert "2 need attention: 1 expired, 1 critical." in body
    assert "1 muted." in body
    assert "-" not in re.sub(r"Idlarr|\d+d", "", body.split("\n", 1)[1]), \
        "no negative day counts: the old body printed the most overdue as '-10d left'"


def test_heartbeat_lists_what_turns_worse_before_the_next_one(cfg):
    set_tracker(cfg, "alpha", inactivity_days=60)
    set_tracker(cfg, "beta", inactivity_days=60)
    now = datetime.now(timezone.utc)
    auth_at("alpha", now - timedelta(days=35))     # due at ceil(39) -> in 4 days
    auth_at("beta", now - timedelta(days=30))      # due in 9: past the window
    body = app.heartbeat_body(app.statuses(), 7)
    assert "Nothing needs attention." in body
    assert "Next 7 days: Alpha Tracker due in 4d." in body
    assert "Beta" not in body
