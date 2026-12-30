# Managing trackers

Adding, removing and importing them, plus the escape hatch for a site the auth
heuristic cannot read. All of this happens after you are running; see
[Setup](setup.md) to get there.

**From the status page.** **+ Add tracker**, top right. Name and URL are
enough: the id is derived from the name and the host from the URL, both
editable. The entry is appended to `trackers.yml` with its comments intact, and
the generated userscript changes with it, so the browser picks up the new
`@match` on your manager's next update check.

Open a row to change its **limit**, mark it **confirmed** or **immune**, or edit
its **notes**, the first word of which sets the software shown under the
tracker's name, so correcting one corrects the other.

To remove one, open its row and click **remove**, then confirm. Its **auth
history stays in the database** on purpose: re-adding the same id restores the
countdown rather than silently restarting it, which is the failure this whole
service exists to prevent.

New trackers always start at **30 days, unconfirmed**. That is not laziness. A
limit nobody has read off the tracker's own rules page is a guess, and a guess
that is too high is the one that loses the account. Raise it and tick *confirm*
once you have checked.

## Importing from Prowlarr or Jackett

Settings gear → **Import**. Point it at your own Prowlarr or Jackett with an API key and
it lists the private indexers it found, marking which are new and which protocol
each uses. Nothing is written until you click Import. The key is saved so you
can leave the field blank next time. Untick **Remember this key** and that import
does not store the key it was given; untick it and press **Save** to remove a key
already stored. Removing is its own click on purpose, so a stored credential is
never destroyed as a side effect of previewing. An API key aimed at the
wrong instance should cost you a list on screen, not a rewritten config.

**Torrent and usenet, both ticked by default.** Prowlarr holds both, and a
usenet account at somewhere like omgwtfnzbs or NZBs.in lapses for inactivity in
the same way a tracker account does, so there is no reason to watch one and not
the other. Untick either if you only want the one. Jackett is torrent-only and
has nothing else to offer.

Public indexers are never imported, whichever protocol: there is no account to
lose. For usenet the test is inverted (anything not explicitly marked public
counts as private) because Prowlarr does not reliably populate that field for
usenet, and requiring it would drop exactly the sites you came here for.

| | URL | API key |
|---|---|---|
| Prowlarr | `http://prowlarr.local:9696` | Settings → General → API Key |
| Jackett | `http://jackett.local:9117` | top of the Jackett dashboard |

A connection that works is **remembered**, so a container recreate does not send
you back for the key. Leave the key field blank to reuse it; it is only reused
for the same source and URL, never sent to a different host. It is stored in the
database in plaintext and included in the daily backup. Untick **Remember this
key** and press **Save** if that is not what you want. The key is never sent
back to the browser; the field only shows that one is saved.

Public indexers and usenet are skipped: there is no account to lose. Trackers
already in your config are skipped too, matched on **site** as well as id, so a
tracker Prowlarr names differently is not added twice.

Matching is by site rather than by exact hostname, and API hosts are rewritten
to the site you actually log in on. Prowlarr stores BroadcasTheNet as
`api.broadcasthe.net`; that is one tracker with `broadcasthe.net`, not two. It
matters more than it sounds: a duplicate splits one account's history across two
rows and leaves **both** countdowns wrong, and a row matching an API host never
sees a browser session, so it would sit at `unknown` forever looking like broken
detection.

**Limits are never imported.** Neither tool knows a tracker's inactivity policy,
so everything arrives at 30 days and unconfirmed like any other new entry. A
limit that showed up looking authoritative and was wrong in the high direction
would be worse than no limit at all.

This talks to your indexer manager, never to a tracker. The no-tracker-traffic
rule is about requests that could get an account banned; Prowlarr on your own
box is not one of those.

## By hand

`trackers.yml` is still the source of truth and is hot-reloaded, so editing it
directly works and needs no restart:

```yaml
  - id: animebytes
    name: AnimeBytes
    url: https://animebytes.tv/
    inactivity_days: 30
    verified: false
    notes: "Gazelle"
```

`url` should point at a page that requires a login. The status page links to
it, and it's where you'll land to reset the clock. `notes` starting with the
tracker software (`Gazelle`, `UNIT3D`, `TBDev`, `Custom`) fills the software
line under the tracker's name for free.

`host` is derived from `url` minus any leading `www.`, and drives the generated
userscript's `@match` line. Set it explicitly only when the domain you log in on
differs from the one you want the row to link to:

```yaml
    host: animebytes.tv
```

**When a tracker moves to a new domain**, type the new address into **Link** in
its drawer and press Enter. Idlarr says the address is on a different site and
offers **Site moved**, which changes `url` and `host` together. The id, login
history and countdown stay. Then update the userscript from the banner at the
top of the page: until you do, it doesn't run on the new domain and visits
there aren't recorded.

There is no second file to keep in sync any more. The `@match` lines and the
`SITES` array are generated from these entries, so an id can no longer drift
between the two and produce a silent `404 unknown tracker`.

### Editing by hand is not a fallback

Both directions are live, and neither overwrites the other:

| | |
|---|---|
| page → file | writes to `trackers.yml`, comments intact |
| file → page | hot-reloaded on change, no restart |
| file → userscript | the generated script's version bumps, so browsers pick it up on your manager's next update check |

Some things are only reachable by hand, because the page deliberately does not
expose them:

| key | why it is not in the UI |
|---|---|
| `host` | derived from `url`; overriding it is rare and easy to get wrong |
| `software` | normally derived from the first word of `notes` |
| the `defaults:` block | timezone, `check_hour`, and the fallback limit |

Bulk edits are also just faster in an editor. Twenty trackers is twenty
dialogs on the page and one search-and-replace in the file.

# Alerting earlier on a short limit

The `due` rung fires at `alert_at_pct` of a tracker's limit, 65% by default.
On a short limit that is often past `warn` already, so `due` never fires: at 30
days, 65% is day 20 and `warn` starts at day 16.

Lower it for that tracker alone with **alert at** in the row drawer, or
`alert_at_pct` in the config. Accepted range is 0.4 to 0.95.

Do **not** lower it globally to fix a short tracker. At 0.4 a 365-day tracker
starts nagging 219 days before it matters, and alerts you learn to ignore are
worse than no alerts.

## A site the heuristic can't read

Single-page apps often keep no logout control in the DOM until you open a user
menu, which passive detection can't do. You normally do not have to do anything
about that by hand: the row says `can't tell`, and its drawer asks whether you
were signed in and offers an element the script found. See
[When a row says can't tell](../README.md#when-a-row-says-cant-tell).

What that sets is `auth_sel`: a CSS selector for anything that only exists when
you're authenticated. You can also set it yourself, in **Detect** in the row
drawer or in the file. A per-account download link, an upload button, your
username:

```yaml
  - id: example
    name: Example
    url: https://example.cc/browse
    auth_sel: 'a[href*="/torrent?key="]'
```

The script learns it from the reply to its next ping, so a change applies on
your next visit to that tracker, within a minute, with no userscript update. It is also baked
into the generated script's `SITES` entry as `authSel`, which is what a fresh
install starts from.

A selector used to be file-only, on the reasoning that a text box invites
guesses and a wrong one fails silently. It no longer fails silently: if the
element you set is not on the page, the row asks whether you were signed in,
and answering yes clears it so the script can look again.

A passkey in a download URL is stronger evidence than a logout link, since it
cannot be rendered for an anonymous visitor. Note that such links usually only
appear on torrent-listing pages. Point that tracker's `url` at its browse page.

**Removing** a tracker is the reverse: delete both entries and reinstall. Its
recorded events stay in the database, so re-adding the same `id` later resumes
the old countdown rather than starting fresh.


# Snooze

Trackers with a **vacation mode**, or an account you have parked deliberately.
Open the row, set a date under **snooze**, and it stops alerting until then.

The countdown keeps running and stays on screen, because you still want to know when
the account actually expires while deciding whether to extend. Only the alerts
are suppressed.

**It expires by itself.** That is the whole reason to use snooze rather than
`immune`: an immune tracker stays immune until you remember to undo it, and
forgetting means an account you still care about is silently no longer watched.
A snooze that runs out simply resumes counting.

Clear the date to resume immediately. A snooze longer than a year is refused:
past that you want `immune`, which says so on the row instead of hiding a
countdown behind a date nobody will revisit. A date the service cannot parse is
ignored rather than honored, so a typo keeps alerting instead of silently
muting.

# Immune trackers

Some accounts can't be pruned at all: you donated, your user class is exempt, or
the site has a standing exemption. Hit `immune` on that row and it moves to its
own section: no countdown, no alerts ever, and it leaves the unconfirmed-limits
denominator, so `1/21` means 21 trackers still actually need a number.

A reason field appears when you toggle it on. Fill it in. In six months you will
not remember whether it was the donation or the user class, and if the site
changes its policy that's the only thing that tells you what to re-check.

Immunity outranks every other state, including `expired`. An immune tracker that
hasn't been touched in 200 days is still fine, and saying otherwise would train
you to ignore the alerts that matter.

