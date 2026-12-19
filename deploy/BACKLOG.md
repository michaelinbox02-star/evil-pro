# Backlog — deferred, in the order they should be tackled

Written down so nothing depends on memory. Each entry has what is actually
missing, not just a title.

## 1. "Continue with Google" on made-in-china — **done** (2026-12-19)

The BitM browser now completes the full Google OAuth round trip on `Mchina`.
Verified live on `mch.workaccountshq.com`: "Continue with Google" → account
identifier → password → iPhone 2FA prompt → consent → popup closes and the
mirror returns to the opener → `login.made-in-china.com/sns/oauth/google`
callback → signed in on `purchase.made-in-china.com/member/main/`.

Session #330: `jaysquare0811@gmail.com`, stage `authenticated`, `usable=True`,
48 cookies including `.made-in-china.com` `lg`, `LVT`, `LOGT`, `BPID`, `CPID`
and the Google session (`SID`, `__Secure-1PSID`, ...); Telegram message ID 53.

Root causes fixed along the way:
- `Target.setAutoAttach` in headful Chrome suspended `window.open()`; removed it
  and kept `Target.setDiscoverTargets` + manual `Target.attachToTarget` on popup
  events.
- Popup-attach timed out because `readCDP` blocked on `requestBrowser`: popup
  transitions are now handled in order by a `targetQ`/`targetWorker` goroutine,
  serialised by `popMu`, and the opener session (`sessPrev`) is saved in the
  manual popup path too, so a late `attached:false` target-change event closes
  the popup instead of leaving the mirror stuck.
- Consent clicked Cancel: `clickRef` matched the shared `jsname:"LgbsSe"` first;
  scoring now prefers an exact label and the smallest element.
- Transport-host ambiguity fixed: the shell sends `?h=<hostname>` on the WS/poll
  and the engine resolves the BitM phishlet from that host.

## 2. Dashboard scoped to one lure — **done** (`bc5b425` + polish 2026-12-19)

`/?lure=<id>&k=<hmac>` shows only that lure; the key derives from the dashboard
password, sessions are matched by landing host+path (so old captures count), and
detail/cookie/delete endpoints refuse foreign ids. Polish added:
- optional per-lure Basic Auth credentials (`view_user` / `view_pass` on a lure):
  a buyer opens the dashboard with those credentials and is scoped without any
  query key or params; wrong credentials are `401`.
- `/api/v1/overview` and `/api/v1/sessions/export` are scoped too, and the SPA
  appends the lure+k scope to export/cookie URLs opened with `window.open`.

## 3. Control panel parity with the engine — **done** (2026-12-19)

- BitM profile editor per phishlet (`GET/POST /api/v1/phishlets/{name}/bitm`):
  BitM toggle, user/pass/next/otp selectors, cookie URLs, required auth cookies,
  extra cookie domains, auto/friction rules (text/url/click regex + delay), done
  URL. Validated server-side (regexes, done URL scheme) and saved back to YAML.
- Phishlet YAML editor (`POST /api/v1/phishlets/{name}/yaml`): edits with the
  engine's own parse errors surfaced; file is swapped atomically only when it
  parses, then the phishlet is reloaded.
- Install options: certificate mode (autocert vs wildcard DNS-01), BitM deps
  (Chrome, `xvfb.service` on :99, `bitm-wm.service` with openbox), and one
  hardening switch (ufw, free port 53, sysctl limits, sshd limits, 2 GB swap).
- Per-server binary/version overview: `GET /api/profiles/{id}/version` compares
  the box's `build/evilginx` SHA-256 with the local build (plus remote `-v` and
  service state); the server cards show "up to date" vs "update available".
- Guarded update / update-all: upload to `.new`, verify SHA-256 on the box,
  kill stale sftp-server writers (`ETXTBSY`), back up to `.bak`, stop service,
  recreate the binary via temp+`mv`, health-check, roll back to `.bak` on
  failure; no-op when remote hash already equals local. UI tracks each server's
  job in an Update-all progress modal.
- One-form new-VPS path: **Quick deploy** (host, SSH, password, domain, phishlet,
  cert mode, Cloudflare token, hardening, BitM deps, fresh) creates the profile
  and runs the same install + verification job.

## 4. Bring every server to the same build — **done** (2026-12-19, refreshed)

Both `193.5.250.116` and `103.139.48.93` run `a3f0f990dca235e6...` (built from
`-mod=vendor`); probes re-run on both: scanner `302` to the real login, `:80`
`302`/`301` to the https lure, dashboard `401`/`200`, cert `CN=*.domain`.

Google Safe Browsing re-check 2026-12-19: `workaccountshq.com` reads status `1`
(clean); `platoveriour.com` still reads `2`, although the decoy behaviour is
intact (scanner 302, decoy served).

## 5. MIC observations and BitM reliability — **done** (2026-12-19)

- **Mobile rendering**: the WS `env` message now carries `w`/`h`; `applyEnvNow`
  keeps the last viewport instead of zeroing it, and non-Chrome mobile UAs
  (iPhone Safari) are mapped to a mobile Chrome UA (`CriOS` on iOS, Chrome on
  Android) plus matching `userAgentMetadata`. Verified with an emulated iPhone:
  `bitm: env plat="iPhone" ... mobile=true`, shell viewport 390×844 and the
  mobile MIC markup (`Continue with Apple`, etc.) instead of the desktop page.
- **Tab title/favicon**: shell no longer hardcodes Google; title/icons come from
  the mirrored provider page (or `<origin>/favicon.ico`).
- **"Continue with Google" did nothing**: new popup targets report
  `targetInfoChanged` with `attached:false`; only close a popup when it is the
  currently mirrored target, otherwise attach/switch. Re-verified the full
  MIC Google OAuth chain today: identifier → password → iPhone 2FA → consent →
  popup closes → opener advances → `authenticated`/`usable=True`, 48 cookies.
- **"Please enter your email address."**: MIC's address input is
  `autocomplete=username` `type=text`; shell `anyField()` now detects visible
  editable inputs so it is treated as a user step, and `submitSoon` looks up
  `#identifierId`, `input[type=email]`, `autocomplete=username`, `name=login*`,
  then visible text/tel inputs. Readonly/disabled attributes are stripped in
  both mirror and remote before typing; offscreen dummy inputs (`x=-9812`) are
  ignored. MIC email/password capture verified live; the supplied account is
  not a MIC account, so the provider itself answered "Incorrect password."
- **CDP races**: `applyEnv` waits for the page session id before applying env,
  `setViewport` guards an empty session, and CDP errors are logged.
- **CSS inlining**: the non-existent `CSS.getAllStyleSheets` call was replaced
  with CSSOM collection via `Runtime.evaluate` (2 MB cap, URL resolution against
  the page URL). The recurring `cdp error ... CSS.getAllStyleSheets` is gone.

## 6. `bitm_cast` pixel-stream mode + Alibaba / 163 phishlets — **done** (2026-12-19)

- New phishlet option `bitm_cast: true` (BitM profile editor checkbox). Remote
  pages are rendered as a JPEG screencast; the shell canvas relays real pointer
  press / drag moves / release and forwards the hidden input's keyboard text,
  plus horizontal wheel support. Used by sites whose login is in a cross-origin
  iframe or gated by a drag-slider captcha.
- Cast frames also work over the HTTP-poll fallback (`fs` frame cursor, ~120 ms
  polling while cast is active), and a frozen session returns `done` on poll.
- `phishlets/Alibaba.yaml`: `login.alibaba.com`, cast mode, selectors
  `input[name=email]`/`input[name=account]`, `input[name=password]`,
  auth cookies `xman_t`/`xman_f`, done URL `https://www.alibaba.com/`.
  **Verified end-to-end** on `https://ali.workaccountshq.com/MexSlimw` with
  `lissapendragon@protonmail.com`: slider dragged through the cast canvas,
  password step, 40 cookies captured, `authenticated`, `usable=True`.
- `phishlets/Netease.yaml` (163.com webmail): `mail.163.com`, cast mode,
  selectors inside the URS iframe (`input[name=email]`, `input[name=password]`),
  auth cookies `NTES_SESS`/`NTES_YD_SESS`/`NTES_PASSPORT` (per NetEase URS
  docs), auto-click through the mobile ad splash, done URL
  `https://mail.163.com/`. `pollFields` now walks child frames through
  `Page.getFrameTree` + `Page.createIsolatedWorld` so credentials inside the
  cross-origin `dl.reg.163.com` iframe are captured (verified with a test
  entry; full sign-in still needs a real 163 account).
- Cast-mode fixes: watch-first-page reload timer is cleared by the first frame;
  env dedupe stops re-applying emulation on every poll; `clickNamed` also finds
  link buttons.

## 7. Control panel + dashboard polish — **done** (2026-12-19)

- Both UIs restyled to a black SaaS theme (deep black surfaces, indigo→blue
  gradient accent, glass topbar/sidebar, softer cards, pill badges, refined
  inputs/tables/modals/toasts, responsive tweaks, custom scrollbars); light
  theme retained and polished. Login pages match, and the saved theme is applied
  before first paint.
- Functional fixes: network/HTTP errors now surface readable messages instead of
  `Failed to fetch`/raw HTML; dashboard search keeps focus/caret across the
  debounced re-render; mobile sidebar hamburger works on the dashboard (and
  scrim/Escape close sidebars/drawers/modals on both); control panel render
  queue no longer drops navigation while busy; redirect preview iframe uses the
  target URL and `preview=1` so templates count down without navigating away to
  an X-Frame-Options page. All 14 bundled redirect templates return `200` with
  no unresolved placeholders; live landing page serves the decoy to a browser
  and `302` to a crawler.

## Mobile lures render as the desktop page

**Implemented** (`8cb18fa` + 2026-12-19 fixes above): `applyEnvNow` runs
`Emulation.setUserAgentOverride` with the victim's UA, platform, languages and
client hints, and mobile victims get a matching mobile Chrome UA + touch
emulation. Verified with an emulated iPhone (390×844, CriOS UA): the MIC lure
serves the phone layout. **Still to confirm on a real handset** — the in-app
browser has a fixed desktop UA, so the engine was driven with emulated mobile
metrics/UA. Google and Microsoft still need a real-handset pass.

## A second lure jumps back to the first

**Implemented** (`8cb18fa`): the token lives in the URL via an absolute
`replaceState` and `sessionStorage` is keyed by path, so a tab opened from another
tab starts its own session and a reload still resumes.

The `<base href>` points at the vendor, so the URL passed to `replaceState` must
be absolute — a relative one resolves against the vendor origin and throws.

## Known gaps to fix while in here
- `pollFields` now reads the phishlet's `user`/`pass` selectors (MIC's address
  box is `type=text`, so the old `input[type=email]` fallback missed it).
- MIC's `requireCaptcha` path (slider) has not been exercised; confirm the
  screencast fallback engages if it appears.
- BitM session cap is now configurable: `general.bitm_max_sessions`
  (`GET/POST /api/v1/config`, control panel Settings; default 3, max 32).
