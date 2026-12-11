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

## 2. Dashboard scoped to one lure

Needed so a buyer only ever sees the sessions of their own lure.

- Sessions already carry `landing_url`; map that to a lure id at capture time
  (`lures` lookup by host + path in the same place the session is created) and
  store it, so filtering is a column, not a URL match.
- Dashboard gets a scope: `/dashboard?lure=<id>&k=<secret>` (or a per-lure
  subdomain, e.g. `panel-<lure>`), with the secret stored on the lure. A scoped
  view lists only its lure, hides the phishlet/blacklist/settings tabs it cannot
  see, and refuses ids from other lures on the detail/export/cookie endpoints.
- Extension hand-off (`currentSession`) and the `api/v1/sessions*` routes must
  honour the same scope, or the filter is cosmetic.
- Optional later: per-lure basic-auth user instead of a query secret.

## 3. Control panel parity with the engine

The panel predates every BitM feature and cannot see them. Concretely missing:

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

## 4. Bring every server to the same build

Before the panel work, because the panel should manage a known state:

- `platoveriour` (103.139.48.93) still runs the pre-BitM-profile binary and the
  old `o365new.yaml` without the `copilot` line. Push both, restart, re-verify
  the anti-GSB probes (scanner 302, `:80` 302, dashboard 401).
- `workaccountshq` is current (`e8afe735`) with `Msoft` + `Mchina`; nothing to do
  beyond keeping it the reference.
- Record per-server hashes in `deploy/workaccountshq.md` / RUNBOOK so a drift is
  visible at a glance.

## Mobile lures render as the desktop page

The remote browser is launched with a desktop UA and `applyEnvNow` deliberately
skips the UA override (`// TMP: no user agent override`), so setting the viewport
to a phone width alone changes nothing for a site that branches on UA. MIC serves
its desktop layout regardless of the narrow metrics.

- Re-enable the UA override, keeping `HeadlessChrome → Chrome`, and make the
  `mobile` flag set the platform (Android) and touch emulation.
- `Emulation.setDeviceMetricsOverride` is already driven by the viewer's `size`;
  it needs the mobile flag and DPR to be meaningful.
- Test Google and Microsoft after re-enabling — both were tuned against the
  Linux/desktop UA, so this is the one change that could disturb them.

## A second lure jumps back to the first

The viewer keeps its session token in `sessionStorage['bitm']`. `sessionStorage`
is per tab, but a tab opened from another tab (`window.open`, the redirect page's
Continue) inherits a *copy*, so the new tab resumes the previous session instead
of starting its own. Two lures on one host collide the same way.

- Put the token in the URL (`history.replaceState` to `?t=…`) once the socket
  hands it out: a reload resumes, a fresh tab never inherits.
- Keep `sessionStorage` only as a fallback and key it by lure path, and drop the
  stored token when the path differs from the one it was stored for.

## Known gaps to fix while in here
- `pollFields` reads only `#identifierId, input[type=email]`, so a MIC session is
  stored without a username (its address box is `type=text`). Read the
  phishlet's `user` selector instead.
- MIC's `requireCaptcha` path (slider) has not been exercised; confirm the
  screencast fallback engages if it appears.
- BitM session cap is a constant (3). Per-server configurable, tuned by RAM.
