#!/usr/bin/env python3
"""What the UI review before v1.14.0 found (2026-12-30).

The behavior was checked in a real browser; CI has none, so these pin the
parts a refactor would quietly drop.

Run:  .venv/bin/python -m pytest tests/test_ux_review.py -q
"""

import os
import re
import shutil
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

import pytest

_tmp = tempfile.mkdtemp(prefix="idlarr-ux-test-")
os.environ["IDLARR_DB"] = str(Path(_tmp) / "test.db")
os.environ["IDLARR_CONFIG"] = str(Path(__file__).parent / "tests_fixture.yml")
os.environ.setdefault("IDLARR_TOKEN", "test-token")

import app  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402


@pytest.fixture
def client(tmp_path, monkeypatch):
    path = tmp_path / "trackers.yml"
    shutil.copy(Path(__file__).parent / "tests_fixture.yml", path)
    monkeypatch.setattr(app, "CONFIG_PATH", path)
    app._cfg_cache["data"] = None
    app.init_db()
    with app.db() as conn:
        conn.execute("DELETE FROM state")
        conn.execute("DELETE FROM events")
    yield TestClient(app.app)
    app._cfg_cache["data"] = None


def _lum(h):
    v = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    v = [x / 12.92 if x <= .03928 else ((x + .055) / 1.055) ** 2.4 for x in v]
    return .2126 * v[0] + .7152 * v[1] + .0722 * v[2]


@pytest.mark.parametrize("key", app.THEME_KEYS)
@pytest.mark.parametrize("state", list(app.RANK))
def test_every_state_is_readable_on_its_row(key, state):
    """WCAG AA for text. `unknown` was 2.0 to 3.4, in all five themes."""
    t = app.THEMES[key]
    a, b = sorted((_lum(t[state]), _lum(t["head"])), reverse=True)
    assert (a + .05) / (b + .05) >= 4.5


def test_native_controls_follow_the_theme():
    for page in (app.PAGE, app.LOGIN_PAGE):
        assert "color-scheme:var(--scheme)" in page
    assert app.THEMES["paper"]["scheme"] == "light"
    assert {t["scheme"] for k, t in app.THEMES.items() if k != "paper"} == {"dark"}


def test_a_snooze_in_the_past_is_refused(client):
    today = datetime.now(app.local_tz()).date()
    r = client.post("/api/limit/alpha", json={"snooze_until": str(today - timedelta(days=1))})
    assert r.status_code == 400 and "passed" in r.json()["detail"]
    assert client.post("/api/limit/alpha", json={"snooze_until": str(today)}).status_code == 200


def test_every_field_has_a_name(client):
    """An input with no label is announced as "edit text"."""
    page = client.get("/").text
    labelled = set(re.findall(r'<label for="(\w+)"', page))
    bare = []
    for tag in re.findall(r"<(?:input|select)\b[^>]*>", page):
        ident = re.search(r'\bid="(\w+)"', tag)
        if ('type="hidden"' in tag or 'type="file"' in tag or 'type="checkbox"' in tag
                or "aria-label=" in tag or (ident and ident.group(1) in labelled)):
            continue
        bare.append(tag)
    assert not bare, bare


def test_both_dialogs_hold_and_return_focus():
    js = app.PAGE.split("<script>")[1]
    assert app.PAGE.count('role="dialog"') == 1
    assert js.count("holdPage()") == 2 and js.count("freePage()") == 2
    esc = js[js.index("if(e.key!=='Escape')return;"):][:200]
    assert "closeSheet()" in esc and "closeTrk()" in esc


def test_undo_asks_first():
    js = app.PAGE
    undo = js[js.index("undo.addEventListener"):js.index("post('/api/unmark/'")]
    assert "if(!uarm)" in undo and "return;}" in undo


def test_a_redrawn_drawer_gets_the_message():
    drawer = app.PAGE[app.PAGE.index("function drawer("):app.PAGE.index("// ---- tab title")]
    assert drawer.count("drawer(tr)") == 2, "redraw() must be the only thing that rebuilds it"
    assert "return msg;" in drawer


def test_the_counts_follow_an_edit(client):
    paint = app.PAGE[app.PAGE.index("function paint("):app.PAGE.index("function drawer(")]
    assert "recount();" in paint
    legend = client.get("/").text.split('<div class="legend">')[1].split("<table>")[0]
    assert len(re.findall(r'data-s="\w+"', legend)) == len(app.RANK)


def test_headings_sort_from_the_keyboard():
    heads = re.findall(r"<th data-k=.*?</th>", app.PAGE)
    assert len(heads) == 4 and all("<button>" in h for h in heads)
