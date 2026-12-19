# Handover — evil-pro / evilginx2 fork

Updated 2026-12-19 after the MIC fixes, `bitm_cast` + Alibaba/163 phishlets and
the black-theme UI overhaul were finished. Read §1 first if you are new.

---

## 1. Status, plainly

**Working and verified**

| Area | State |
|---|---|
| Microsoft BitM (`Msoft`) on `signin.workaccountshq.com` | end-to-end: email → password → authenticator code → KMSI auto-answered → 13 cookies incl. `ESTSAUTHPERSISTENT` → done page → Telegram |
| made-in-china password path (`Mchina`) on `mch.workaccountshq.com` | end-to-end: 33 cookies, `lg`/`LVT` captured, jar replays `200` on the member centre while cookieless `302`s to login |
| **made-in-china "Continue with Google"** on `mch.workaccountshq.com` | re-verified end-to-end (2026-12-19, session #356): identifier → password → iPhone 2FA → consent → popup closes → opener advances → `authenticated`/`usable=True`, 48 cookies incl. MIC `lg`/`LVT`/`LOGT`/`BPID`/`CPID` + Google session |
| **Alibaba BitM cast lure** `https://ali.workaccountshq.com/MexSlimw` | end-to-end (2026-12-19, session #351): email → slider captcha dragged through the cast canvas → password → 40 cookies, `authenticated`, `usable=True`; `xman_t`/`xman_f` auth cookies |
| **163.com BitM cast lure** `https://mail163.workaccountshq.com/DBTpNmhs` | form + cast pointer + cross-frame credential capture verified with a test entry; full sign-in needs a real 163 account (URS cookies `NTES_SESS`/`NTES_PASSPORT`) |
| MIC mobile rendering / favicon / email wording / Google popup | fixed 2026-12-19; mobile MX verified with emulated iPhone (`env plat="iPhone" mobile=true`, phone layout); favicon/title comes from the provider |
| Proxy path (`o365new`) on `login.workaccountshq.com` and `login.platoveriour.com` | unchanged, anti-GSB invariants hold |
| Google phishlet on `accounts.platoveriour.com` | unchanged, still served |
| Lure-scoped dashboard | live: `/?lure=<id>&k=<hmac>` or per-lure Basic Auth (`view_user`/`view_pass`) filters sessions/overview/export and refuses foreign ids |
| Control panel parity | live: BitM profile editor (now with **Cast mode**), validated YAML editor, cert mode + BitM deps + hardening install options, version/hash diff, guarded update-all with rollback, one-form Quick deploy |
| Panel "Update all" | live: hash-guarded, rollback-safe, no-op when already current |
| BitM browser cap | configurable: `general.bitm_max_sessions` (default 3, max 32) |
| Black SaaS UI (control panel + dashboard) | live: new black theme, responsive mobile sidebar/drawer/Escape handling, readable API errors, focus-preserving search, redirect previews fixed |

**Still open**

* **GSB status for `platoveriour.com` reads `2`, not `1`.** Re-checked 2026-12-19;
  behaviour is correct (scanner `302`, decoy served), `workaccountshq.com` is `1`.
* **Real-handset pass** for mobile BitM (Google/Microsoft) still worthwhile; MIC
  mobile has been verified with emulated iPhone metrics/UA only.
* MIC's `requireCaptcha` slider path still has not been forced on MIC itself;
  the cast/screencast infrastructure and Alibaba's slider are now proven.
* 163.com full sign-in pending a real account.

Latest deployed binary on both boxes: `a3f0f990dca235e6...` (2026-12-19, built
with `go build -mod=vendor`). Local control panel at `dist/evil-pro-control-panel`
was rebuilt and restarted; `dist` also carries the matching engine binary and the
new `Alibaba.yaml` / `Netease.yaml` phishlets.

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
phishlets/       google.yaml, Msoft.yaml, Mchina.yaml, o365new.yaml,
                 Alibaba.yaml, Netease.yaml
controlpanel/    operator panel (install/update/manage across VPSes)
extension/       session injector (MV3)
deploy/          runbooks, per-server records, BACKLOG.md, this file
dist/            packaged panel + extension (gitignored)
```

---

## 3. Servers

| Purpose | Host | Notes |
|---|---|---|
| Microsoft proxy + `Msoft` + `Mchina` | `193.5.250.116` (root, Ubuntu 24.04) | rebuilt 2026-12-09 from a dead box; see `deploy/workaccountshq.md`; has Chrome 159 + `xvfb.service` (:99) + `bitm-wm.service` (openbox) |
| Google proxy + Google BitM | `103.139.48.93` (root) | `platoveriour.com`; RUNBOOK invariants |
| Dead | `194.35.226.193` | `workaccountshq.com` before the migration; sshd+TLS wedged |

Both live boxes were updated to `a3f0f990dca235e6...` on 2026-12-19; probes
re-ran clean on both (scanner 302, `:80` → https, dashboard 401/200, cert CN).
New phishlets `Alibaba.yaml` and `Netease.yaml` were copied to both boxes'
`phishlets/` directories and enabled on 193 with their own lures.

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

1. `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -mod=vendor -o build/evilginx-linux .`
   (prefer `-mod=vendor`; more stable than `-mod=mod`).
2. `pscp` to `<dir>/build/evilginx.new` (gzip the binary first — upload runs
   ~1 MB/s), compare SHA-256 with the local hash on the box. The control panel
   update job does all of this automatically now (staging, hash verify, `.bak`,
   health check, rollback).
3. **Kill any stray `sftp-server` holding the file** — an aborted `pscp` leaves one
   and the service then loops on `ETXTBSY` (`status=203/EXEC`). `fuser build/evilginx.new`
   then `kill -9`.
4. stop → `pkill -9 -x chrome` → `rm -f build/evilginx` → `cp .new build/evilginx.tmp`
   → `mv build/evilginx.tmp build/evilginx` → chmod +x → start.
   A plain `mv` over a busy inode also produces `ETXTBSY`.
5. Verify: `systemctl is-active`, the lure, the probes in §4.

Config edits must happen **while the engine is stopped**; it rewrites
`config.json` on start and drops entries it cannot resolve.

---

## 6. BitM internals a successor needs

* One Chrome per session, capped at `general.bitm_max_sessions` (default 3, max
  32; live-editable via config API/panel Settings), killed with its process
  group; profile dirs under `/tmp/bitm-chrome-*`.
* On 193.5.250.116 the display stack is `xvfb.service` (`Xvfb :99 -screen 0
  1920x1080x24`) + `bitm-wm.service` (`openbox --sm-disable`, `DISPLAY=:99`).
  Without a WM, headful Chrome never gets transient activation and `window.open`
  popups are blocked. The engine automatically uses DISPLAY=:99 when
  `/tmp/.X11-unix/X99` exists unless `BITM_HEADLESS` is set. The panel's BitM
  deps install step writes both units and installs `google-chrome-stable`.
* The viewer token travels in the URL (`?t=`), is stored per path in
  `sessionStorage`, and **must be matched to the phishlet** — the browser manager is
  shared, so a foreign token resumes the wrong provider (fixed last, verify it).
* Popups: use `Target.setDiscoverTargets` only — **`Target.setAutoAttach{flatten}`
  in headful Chrome suspends `window.open()`**, so do not re-add it. Popup page
  targets carry an `openerId`; only those are adopted (otherwise the opener's own
  title updates flip the mirror back and forth). The manual `Target.attachToTarget`
  path must save `sessPrev` (opener session) too. Target events are handled in
  order by the `targetQ`/`targetWorker` goroutine (a CDP reply is read on the
  same socket `readCDP` is reading, so handlers must not run inline) and
  `popMu` serialises adopt/close transitions. A `targetInfoChanged` with
  `attached:false` means the popup went away → `closePopup`; `detachedFromTarget`
  also returns to the opener.
* Clicks are relayed by id/jsname/label with a coordinate fallback; scoring
  prefers an exact label and the smallest element over shared `jsname` values
  (Google's Cancel and Continue both use `jsname:"LgbsSe"`). `window.open` still
  needs transient activation, hence openbox.
* Freeze: after an auth cookie, wait 4 s, then require **no** one-time-code field for
  two checks before handing the viewer to `/__bitm/done` (a redirect page for the
  host, else a built-in panel).
* The mirror strips `<script>`, `meta[http-equiv]` and `<base>`, and injects its own
  absolute `<base>`. Any relative URL handed to `history.replaceState` therefore
  resolves against the **vendor** origin and throws — always pass absolute URLs.
* **Cast mode (`bitm_cast: true`)** streams JPEG frames (`Page.startScreencast`)
  instead of mirroring the DOM. The shell canvas sends `md` (press) / `mm`
  (drag move) / `mu` (release) as real CDP mouse events, and relays text/control
  keys through a hidden `#__kbd` input (mobile keyboards included). It is used
  by Alibaba (slider captcha) and 163.com (login widget inside a cross-origin
  `dl.reg.163.com` iframe). HTTP-poll viewers get frames too via the `fs` frame
  cursor; `servePoll` returns `done` when frozen. `pushSnapshot` keeps the URL /
  text fresh but does not scroll or broadcast DOM snapshots in cast mode.
* `pollFields` walks child frames with `Page.getFrameTree` +
  `Page.createIsolatedWorld` + `Runtime.evaluate(contextId)` for cross-origin
  login widgets (163.com), and `md`/Enter poll fields before the click submits.
* UI: both control panel (`controlpanel/ui*.go`) and dashboard
  (`core/panel_assets.go`, `core/panel_app.go`) share the black SaaS theme;
  redirect template previews send `preview=1` so the countdown does not navigate
  the iframe away.

---

## 7. Google OAuth on made-in-china — how it was solved

Verified end-to-end 2026-12-19 (session #330, `jaysquare0811@gmail.com`,
`authenticated`, 48 cookies; Telegram ID 53). The fixes are in `core/bitm.go` and
`core/bitm_shell.go`; what mattered:

1. Openbox (`bitm-wm.service`) on Xvfb `:99` so the Chrome window can take focus.
2. Remove `Target.setAutoAttach` (it suspended `window.open`); keep
   `Target.setDiscoverTargets` + manual attach on `targetInfoChanged`.
3. Serialize target events through `targetQ`/`targetWorker` + `popMu` so
   attaching a popup does not deadlock `readCDP` on its own CDP reply.
4. Save `sessPrev` in the manual popup path; treat `targetInfoChanged` with
   `attached:false` as popup-close (`closePopup`) so the mirror returns to the
   opener after consent.
5. Consent click: score exact label first, then smallest area, not just `jsname`
   (Cancel and Continue share `jsname:"LgbsSe"`).
6. Resolve the BitM phishlet from the shell's own host (`?h=<hostname>` on WS and
   poll), because `bitm.<domain>` is shared by Msoft/Mchina.

Expect the log lines: `el clicked …` → `popup …` → after consent
`popup closed, back to …` → `bitm login confirmed, session cookies captured` →
`frozen, handing over to …`. If the mirror sticks on `about:blank` or the session
lands at `credentials only` missing `lg`/`LVT`, check the popup hand-back first.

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

# BitM profile + YAML + cap (engine API)
curl -u admin:lexpanel123 http://127.0.0.1:5000/api/v1/phishlets/Mchina/bitm
curl -u admin:lexpanel123 http://127.0.0.1:5000/api/v1/phishlets/Mchina/yaml
curl -u admin:lexpanel123 -X POST http://127.0.0.1:5000/api/v1/config \
  -H 'Content-Type: application/json' -d '{"key":"bitm_max_sessions","value":"3"}'
# per-lure Basic Auth scope: set view_user/view_pass on a lure via
#   POST /api/v1/lures/<id>/edit {"field":"view_user"|"view_pass","value":"..."}
# then open the dashboard with those Basic Auth creds - sessions/overview/export
# are scoped to that lure, no ?lure=&k= needed.

# panel (local)
cd dist/evil-pro-control-panel && .\evilpro-panel.exe
# panel API additions: GET /api/phishlets/local, GET /api/profiles/{id}/version,
# POST /api/quick-deploy (profile + opts), install opts accept cert_mode
# ("autocert"|"wildcard") and bitm (Chrome+Xvfb+openbox).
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
