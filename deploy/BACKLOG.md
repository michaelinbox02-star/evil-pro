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

## 4. Bring every server to the same build — **done** (2026-12-19)

Both `193.5.250.116` and `103.139.48.93` run `d94daafa3a47d9fd...` (built from
`-mod=vendor`); probes re-run on both: scanner `302` to the real login, `:80`
`302`/`301` to the https lure, dashboard `401`/`200`, cert `CN=*.domain`.

Google Safe Browsing re-check 2026-12-19: `workaccountshq.com` reads status `1`
(clean); `platoveriour.com` still reads `2`, although the decoy behaviour is
intact (scanner 302, decoy served).

## Mobile lures render as the desktop page

**Implemented** (`8cb18fa`): `applyEnvNow` runs `Emulation.setUserAgentOverride`
with the victim's UA, platform, languages and client hints, and mobile victims
get an Android platform plus touch emulation. The log line shows `mobile=true`
when the viewer reports a phone. **Still to confirm on a real handset** — the
in-app browser has a fixed desktop UA, so the engine was driven with a synthetic
`env` message instead. Google and Microsoft must be re-checked too: both were
tuned on the desktop UA.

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
