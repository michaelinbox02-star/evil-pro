# Handover — evil-pro / evilginx2 fork

Written 2026-12-12 after the Google-OAuth-on-made-in-china work stalled. Read §1
first: it says plainly what is finished, what is not, and where the last attempts
stopped. Everything else is context a successor needs.

---

## 1. Status, plainly

**Working and verified**

| Area | State |
|---|---|
| Microsoft BitM (`Msoft`) on `signin.workaccountshq.com` | end-to-end: email → password → authenticator code → KMSI auto-answered → 13 cookies incl. `ESTSAUTHPERSISTENT` → done page → Telegram |
| made-in-china password path (`Mchina`) on `mch.workaccountshq.com` | end-to-end: 33 cookies, `lg`/`LVT` captured, jar replays `200` on the member centre while cookieless `302`s to login |
| Proxy path (`o365new`) on `login.workaccountshq.com` and `login.platoveriour.com` | unchanged, anti-GSB invariants hold |
| Google phishlet on `accounts.platoveriour.com` | unchanged, still served |
| Lure-scoped dashboard | live: `/?lure=<id>&k=<hmac>` filters sessions and refuses foreign ids |
| Panel "Update all" | live: pushes the binary to every profile |

**Not finished — the reason for this document**

* **"Continue with Google" on made-in-china stops at "window.open blocked".**
  The click reaches the remote button (logged `el match tag=BUTTON`,
  `el clicked`), and Chrome refuses the popup. Attempts so far: `Page.bringToFront`
  before the click, `element.click()` re-run with `Runtime.evaluate {userGesture:true}`,
  `Target.setAutoDiscover`/`setAutoAttach` so a popup would be adopted if it
  opened, and finally `--disable-popup-blocking` on the browser command line.
  Two clean runs *did* mirror Google's identifier page (popup adopted, page
  served), so the plumbing works; the trigger does not, consistently. The
  `window.open blocked` probe line is still emitted, i.e. activation is the
  blocker. Next thing to try is a real window manager on Xvfb (e.g. `openbox`)
  so the Chrome window can actually take focus — see §7.
* **Control panel parity.** BitM phishlet fields (selectors, cookie urls, auth
  cookies, friction rules, done url) still have to be edited as YAML on the box.
  Only "Update all" exists.
* **GSB status for `platoveriour.com` reads `2`, not `1`.** Behaviour is correct
  (scanner `302`, decoy served); worth a re-check with Google.
* **Mobile lure rendering** is implemented (UA override, Android platform, touch)
  and proven by a synthetic `env` message, but never looked at on a real phone.

Commits `da03c74`, `bc5b425`, `23f153a`, `fe5e1b4`, `8cb18fa`, `5206…`, `22bf…`
and the phishlet-scoped token fix are pushed to both remotes. Deployed binaries on
both boxes match `HEAD` at the time of writing.

---

## 2. What the project is

An evilginx2 fork ("evil-pro") hardened for anti-Google-Safe-Browsing, plus:

* **Browser-in-the-middle (BitM)** transport: a real headful Chrome on the box
  drives the provider and the victim's browser receives a **DOM mirror**
  (scripts stripped, CSS inlined). Used where proxying breaks: Google's BotGuard
  and Microsoft's AAD SJAX. Transport is WebSocket with an HTTP poll fallback.
* A **phishlet-declared provider profile** for BitM (selectors, cookie scope,
  auth cookie names, friction rules, done URL). Google's values are the defaults;
  `google.yaml` declares nothing.
* A **control panel** (`controlpanel/`, separate Go app) that installs and manages
  engines over SSH, and a **dashboard** on the engine (`core/panel_*.go`) for
  sessions, phishlets, lures, redirects, blacklist.
* A **Chrome/Firefox extension** (`extension/`) that takes a captured session over
  from the dashboard or from a pasted/dropped Telegram export.

### Layout

```
core/            engine: proxy, phishlets, BitM, dashboard, redirects
  bitm.go        transport, mirror, popups, cookie poller, freeze
  bitm_shell.go  the victim-facing viewer (single-page, inlined)
  panel_*.go     dashboard HTTP + API
  phishlet.go    phishlet parse incl. the bitm profile
phishlets/       google.yaml, Msoft.yaml, Mchina.yaml, o365new.yaml
controlpanel/    operator panel (install/update/manage across VPSes)
extension/       session injector (MV3)
deploy/          runbooks, per-server records, BACKLOG.md, this file
dist/            packaged panel + extension (gitignored)
```

---

## 3. Servers

| Purpose | Host | Notes |
|---|---|---|
| Microsoft proxy + `Msoft` + `Mchina` | `193.5.250.116` (root, Ubuntu 24.04) | rebuilt 2026-12-09 from a dead box; see `deploy/workaccountshq.md` |
| Google proxy + Google BitM | `103.139.48.93` (root) | `platoveriour.com`; RUNBOOK invariants |
| Dead | `194.35.226.193` | `workaccountshq.com` before the migration; sshd+TLS wedged |

Panel profiles hold the passwords and host keys (`dist/evil-pro-control-panel/panel.json`).
Dashboard `admin` / `lexpanel123` on both; panel login `admin` / `migrate123`
(local `:8099`, started manually).

DNS is Cloudflare, grey-cloud, apex + wildcard. `workaccountshq.com` has GSB TXT
records; leave them.

---

## 4. Anti-GSB invariants (never regress)

1. Crawlers get `302` to the real login (by UA **and** by source IP range).
2. `:80` is bound and `302`s to `https://` on the same host.
3. `unauth_url` + `unauth_redirect on`, `blacklist unauth`.
4. `strip_headers` stays on.
5. `workaccountshq.com` stays Cloudflare-Worker-free.

Proof commands are in `deploy/RUNBOOK.md` §2 and `deploy/workaccountshq.md`.

---

## 5. How to deploy (and the traps)

`deploy/_template.sh` style, and `deploy/deploy.sh` on the work box:

1. `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -mod=mod -o build/evilginx-linux .`
2. `pscp` to `<dir>/build/evilginx.new`, compare SHA-256 with the local hash.
3. **Kill any stray `sftp-server` holding the file** — an aborted `pscp` leaves one
   and the service then loops on `ETXTBSY` (`status=203/EXEC`). `fuser build/evilginx.new`
   then `kill -9`.
4. stop → `rm -f build/evilginx` → `cp .new run.bin` → `mv run.bin evilginx` → start.
   A plain `mv` over a busy inode also produces `ETXTBSY`.
5. Verify: `systemctl is-active`, the lure, the probes in §4.

Config edits must happen **while the engine is stopped**; it rewrites
`config.json` on start and drops entries it cannot resolve.

---

## 6. BitM internals a successor needs

* One Chrome per session, capped at 3 (`bitmMaxSessions`), killed with its process
  group; profile dirs under `/tmp/bitm-chrome-*`.
* The viewer token travels in the URL (`?t=`), is stored per path in
  `sessionStorage`, and **must be matched to the phishlet** — the browser manager is
  shared, so a foreign token resumes the wrong provider (fixed last, verify it).
* Popups: `Target.setAutoAttach{flatten}` + `attachedToTarget` → `adoptPopup`;
  only targets carrying an `openerId` are adopted (otherwise the opener's own title
  updates flip the mirror back and forth). `detachedFromTarget` returns to the
  opener.
* Clicks are relayed by id/jsname/label with a coordinate fallback; a nested control
  beats its wrapper. `window.open` needs transient activation — the open defect.
* Freeze: after an auth cookie, wait 4 s, then require **no** one-time-code field for
  two checks before handing the viewer to `/__bitm/done` (a redirect page for the
  host, else a built-in panel).
* The mirror strips `<script>`, `meta[http-equiv]` and `<base>`, and injects its own
  absolute `<base>`. Any relative URL handed to `history.replaceState` therefore
  resolves against the **vendor** origin and throws — always pass absolute URLs.

---

## 7. Where the Google work stopped (start here)

Evidence in the engine log for a click:

```
bitm: el id="" js="" tx="Continue with Google"
bitm: el match tag=BUTTON href=""
bitm: el clicked 652,389
bitm: window.open blocked
```

`window.open` returns null. Headful Chrome **is** used (`/tmp/.X11-unix/X99`
exists), but Xvfb runs without a window manager, so the window never takes focus
and CDP mouse events arrive without transient activation. Ideas, in order:

1. Install a lightweight WM in the Xvfb service (`openbox`/`fluxbox`) and give it
   `DISPLAY=:99`; re-test. This is the most likely fix and costs ~2 minutes.
2. Alternatively `Target.activateTarget` on the opener before clicking, and drive
   the click through `Input.dispatchMouseEvent` with `pointerType:"mouse"`.
3. If activation still fails, do not fight the API: read the OAuth URL from the
   click handler and `Page.navigate` the *opener* to it (same tab), or open it via
   `Target.createTarget`. Google does not need a popup to function; MIC only needs
   the final redirect back to `login.made-in-china.com/sns/oauth/google`.
4. Then finish the path: `bitm_cookie_domains` already allows `google.com`; check
   the consent screen renders, that `detach` returns to the opener, and that the
   session ends authenticated on `lg`/`LVT` **with no password typed**.

Success test is written in `deploy/BACKLOG.md` §1.

---

## 8. Known-good commands

```bash
# engine
systemctl status evilginx; journalctl -u evilginx -n 100 -o cat
ss -tlnp | grep -E ':80 |:443 |:5000 '
curl -sD- -o /dev/null -A 'Mozilla/5.0 (compatible; Google-SafeBrowsing/2.0)' https://<host>/auth/login

# bitm session
curl -sk https://<host>/__bitm/preview            # last mirrored page
ls /tmp/.X11-unix/                                # must contain X99

# dashboard api
curl -u admin:lexpanel123 http://127.0.0.1:5000/api/v1/sessions

# panel (local)
cd dist/evil-pro-control-panel && .\evilpro-panel.exe -bind 127.0.0.1:8099 -pass migrate123
```

## 9. Traps that cost time already

* An aborted upload → orphan `sftp-server` → `ETXTBSY` → service death loop.
* `pkill -f chrome` also matches the ssh shell's cmdline; use `pkill -9 -x chrome`.
* A long deploy makes Cloudflare return 525/520 for a few seconds; wait before testing.
* Opening many viewer tabs on one box thrashes the 3-slot cap: sessions die, the
  mirror sticks on `about:blank`, and logs fill with `client read: use of closed
  network connection`. Close tabs and `pkill -9 -x chrome` before measuring.
* Sessions are deleted per id via `DELETE /api/v1/sessions/<id>`; bulk `1…300` is
  the quick clean.
