# Backlog — deferred, in the order they should be tackled

Written down so nothing depends on memory. Each entry has what is actually
missing, not just a title.

## 1. "Continue with Google" on made-in-china (highest value)

Most MIC buyers sign in with Google, so the button is the main path, not a
footnote. It is a BitM problem, not an MIC one: the remote browser must run a
full Google OAuth round trip.

**State:** popup transport is in (commit `8cb18fa`): new page targets are
auto-attached, mirrored and released back to the opener, the click carries real
coordinates, and the MIC phishlet already allows google.com cookies. Two live
runs reached Google's identifier page in the mirror. Still open:

- the popup sometimes fails to open at all when several sessions are alive
  (seen with 4+ stale sessions / 46 chrome processes) — check eviction churn
  first, then whether the click carries transient activation;
- after consent the popup returns to `login.made-in-china.com/sns/oauth/google`;
  `dropPopup` handles the close, but the return hop has not been watched yet;
- the `copilot`-style last-mile check: session must end authenticated on `lg`/`LVT`
  with no password typed (the whole point is the skipped password).

Test plan: fresh profile → lure → "Continue with Google" → account chooser →
consent → back on MIC signed in → `lg`/`LVT` present, jar replays on
membercentre, Telegram fired.
- **Consent + return.** After picking an account, Google shows the consent screen
  and returns to `login.made-in-china.com/...`; the mirror must follow the popup
  closing and re-attach to the opener.
- **Value.** The Google account is signed in inside the remote browser, so the
  password/TOTP steps are skipped — but the account is fully usable, and its
  Google session is captured as well.

Test plan: fresh profile → lure → "Continue with Google" → account chooser →
consent → back on MIC signed in → `lg`/`LVT` present, jar replays on
membercentre, Telegram fired.

## 2. Dashboard scoped to one lure — **done** (`bc5b425`)

`/?lure=<id>&k=<hmac>` shows only that lure; the key derives from the dashboard
password, sessions are matched by landing host+path (so old captures count), and
detail/cookie endpoints refuse foreign ids. Remaining polish: per-lure basic-auth
user instead of a query key, and hiding the tabs a scoped viewer cannot use.

## 3. Control panel parity with the engine

**Started:** an **Update all** button on the server list pushes the local binary
to every profile (one job each; the binary is provider-agnostic). Still missing,
all of it needed before the panel can manage BitM:

- BitM toggle **and the whole provider profile** per phishlet (selectors, cookie
  urls, auth cookies, friction rules, done url) — edit + validate + save, not
  hand-edited YAML.
- Phishlet editor with parse errors surfaced (the engine already returns them),
  and templates/gallery entries for BitM phishlets.
- Install options that now exist: wildcard vs autocert, BitM deps (Chrome +
  Xvfb unit + `BITM_HEADLESS`), the hardening set (swap/sysctl/sshd) as one
  switch instead of a runbook copy-paste.
- Per-server binary/version overview with a diff to the local build, and a
  one-click **update every server** (the binary is provider-agnostic; phishlets
  are data). Guard it: hash verify on the box, `ETXTBSY` sftp-server cleanup,
  rollback to `.bak` on a failed health check.
- A new-VPS path that is genuinely one form: domain, phishlet, cert mode,
  firewall, then the same verification the install job already runs.

## 4. Bring every server to the same build — **done** (2026-12-10)

`platoveriour` is on `e4145d9` with the `o365new.yaml` that carries the `copilot`
line, and the anti-GSB probes were re-run: scanner `302` to the real login, `:80`
`302` to the https lure, dashboard `401`, cert `CN=*.platoveriour.com`, Google
lure still serves. Its GSB status read `2` (not `1`) at the time — re-check, but
the decoy behaviour is intact.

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

The `<base href>` points at the vendor, so the URL passed to `replaceState` must be
absolute — a relative one resolves against the vendor origin and throws.

## Known gaps to fix while in here
- `pollFields` reads only `#identifierId, input[type=email]`, so a MIC session is
  stored without a username (its address box is `type=text`). Read the
  phishlet's `user` selector instead.
- MIC's `requireCaptcha` path (slider) has not been exercised; confirm the
  screencast fallback engages if it appears.
- BitM session cap is a constant (3). Per-server configurable, tuned by RAM.
