#!/usr/bin/env python3
"""Finding a tracker: filter by state, search by name, a count in the tab title.

With two dozen trackers, "which ones are expired" meant scrolling the list and
reading colors, and the only way to know anything needed you was to open the
tab. The counts strip already said how many were in each state; now clicking a
count shows them, a search box narrows by name, host or notes, and the tab
title carries the number a push would be about.

Run:  .venv/bin/python -m pytest tests/test_find.py -q
"""

import os
import re
import shutil
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

_tmp = tempfile.mkdtemp(prefix="idlarr-find-test-")
os.environ["IDLARR_DB"] = str(Path(_tmp) / "test.db")
os.environ["IDLARR_CONFIG"] = str(Path(__file__).parent / "tests_fixture.yml")
os.environ.setdefault("IDLARR_TOKEN", "test-token")

import app  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402

FIXTURE = Path(__file__).parent / "tests_fixture.yml"
STATES = ("expired", "session", "critical", "warn", "due",
          "unknown", "ok", "snoozed", "immune")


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


def auth_ago(tid, days):
    ts = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    with app.db() as conn:
        conn.execute("INSERT INTO events (tracker_id, kind, ts, source) VALUES (?,?,?,?)",
                     (tid, "auth", ts, "userscript"))


def script(page):
    return "\n".join(re.findall(r"<script>(.*?)</script>", page, re.S))


def title(page):
    return re.search(r"<title>(.*?)</title>", page).group(1)


# ---------------------------------------------------------------- the strip

def test_a_count_with_trackers_in_it_is_a_filter_and_a_zero_is_not(cfg, client):
    auth_ago("alpha", 40)          # expired
    auth_ago("beta", 1)            # ok
    page = client.get("/").text
    legend = re.search(r'<div class="legend">(.*?)</div>\s*<table>', page, re.S).group(1)
    cells = re.findall(r"<div ([^>]*)><b>(\d+)</b><span>", legend)
    by_label = {}
    for attrs, n in cells:
        f = re.search(r'data-f="([^"]*)"', attrs)
        by_label[f.group(1) if f else None] = (attrs, int(n))
    assert "expired" in by_label and "ok" in by_label and "unknown" in by_label
    # the zero cells carry no handle: a filter that empties the list is a trap
    zeros = [a for a, n in cells if int(n) == 0]
    assert zeros and all("data-f" not in a and "tabindex" not in a for a in zeros)
    for s in ("expired", "ok"):
        attrs, _ = by_label[s]
        assert 'role="button"' in attrs and 'tabindex="0"' in attrs and "aria-pressed" in attrs
    # the total clears it
    assert 'class="tot" data-f=""' in legend


def test_the_strip_names_every_state_a_row_can_be_in(cfg, client):
    """The filter compares a row's data-state to a cell's data-f, so a state
    missing from the strip is a state that can never be filtered to."""
    assert set(STATES) == set(app.RANK), "strip and RANK disagree"
    src = open(app.__file__).read()
    strip = re.search(r'for s in \(("expired".*?)\)\)\)', src, re.S).group(1)
    assert set(re.findall(r'"(\w+)"', strip)) == set(app.RANK)


def test_the_filter_compares_the_same_attribute_paint_keeps_current(cfg, client):
    js = script(client.get("/").text)
    assert "tr.dataset.state===fstate" in js
    paint = js[js.index("function paint("):js.index("function drawer(")]
    assert "tr.dataset.state=d.state" in paint, \
        "after Seen or Mute the row would filter by the state it had at load"


# -------------------------------------------------------------------- search

def test_every_row_carries_what_the_search_matches(cfg, client):
    page = client.get("/").text
    rows = dict(re.findall(r'<tr class="row" id="t-([^"]+)"[^>]*data-q="([^"]*)"', page))
    assert len(rows) == 7, rows.keys()
    q = rows["omega"]
    assert "omega tracker" in q          # name, lowercased
    assert "omega.example" in q          # host
    assert "unit3d" in q                 # software
    assert "confirm the domain" in q     # notes
    assert q == q.lower()


def test_a_note_cannot_break_out_of_the_search_attribute(cfg, client):
    d = yaml.safe_load(cfg.read_text())
    d["trackers"][0]["notes"] = 'x" onmouseover="alert(1)'
    cfg.write_text(yaml.safe_dump(d))
    app._cfg_cache["data"] = None
    page = client.get("/").text
    from html.parser import HTMLParser
    attrs = {}
    class P(HTMLParser):
        def handle_starttag(self, tag, a):
            a = dict(a)
            if tag == "tr" and a.get("id") == "t-alpha":
                attrs.update(a)
    P().feed(page)
    assert "onmouseover" not in attrs, "the note became an attribute"
    assert 'onmouseover="alert(1)' in attrs["data-q"]


def test_search_box_and_empty_state_exist(cfg, client):
    page = client.get("/").text
    for el in ("q", "nomatch", "qclear"):
        assert f'id="{el}"' in page
    js = script(page)
    assert "(tr.dataset.q||'').includes(q)" in js
    css = re.search(r"<style>(.*?)</style>", page, re.S).group(1)
    # tr.row is display:grid; without !important the hidden row stays visible
    assert "tr.row.off{display:none!important}" in css
    assert ".nomatch.show{display:block}" in css


def test_hiding_a_row_takes_its_open_drawer_with_it(cfg, client):
    js = script(client.get("/").text)
    body = js[js.index("function applyFilter("):js.index("legendEl.addEventListener")]
    assert "nx.remove()" in body and "tr.classList.remove('open')" in body


def test_slash_never_steals_a_keystroke_from_a_field(cfg, client):
    js = script(client.get("/").text)
    block = js[js.index("if(e.key!=='/'"):]
    block = block[:block.index("qin.focus()")]
    assert "input,textarea,select" in block
    assert ".sheet.on" in block, "focus would land on a box hidden behind the panel"


# --------------------------------------------------------------------- title

def test_the_title_counts_what_a_push_would_be_about(cfg, client):
    assert title(client.get("/").text) == "Idlarr - Account Activity Monitor"
    auth_ago("alpha", 40)          # expired, alerting
    auth_ago("beta", 40)           # expired, alerting
    auth_ago("gamma", 1)           # ok
    assert title(client.get("/").text) == "(2) Idlarr - Account Activity Monitor"


def test_a_muted_tracker_does_not_count(cfg, client):
    auth_ago("alpha", 40)
    auth_ago("beta", 40)
    client.post("/api/mute/alpha", json={"mute": True})
    assert title(client.get("/").text).startswith("(1) ")


def test_the_page_recounts_with_the_same_rule(cfg, client):
    js = script(client.get("/").text)
    assert "d.alerting&&!d.muted" in js
    paint = js[js.index("function paint("):js.index("function drawer(")]
    assert "retitle(" in paint, "a mute or Seen would leave the old count in the tab"
    assert "/api/status" in js[js.index("function retitle("):]
    # the base title is read back from what the server rendered, prefix stripped
    pat = re.search(r"document\.title\.replace\(/(.*?)/,''\)", js).group(1)
    pyre = pat.replace("\\(", r"\(").replace("\\)", r"\)")
    assert re.sub(pyre, "", "(12) Idlarr - x") == "Idlarr - x"
