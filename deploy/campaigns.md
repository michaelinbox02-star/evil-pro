# Universal campaign links

A universal campaign gives every recipient one link while routing each visitor
to the sign-in experience that matches their email provider:

```
https://go.<baseDomain>/c/<slug>?login_hint={email}
```

Your sender software fills `{email}` automatically. The link also accepts
`email` and `e` as aliases. No per-recipient token generation is required. The
server normalises the address, mints the opaque AES-256-GCM token server-side,
and forwards the provider's prefill parameter (`Email` for Google,
`login_hint` for Microsoft/others) to the configured lure. Legacy `?t=<token>`
links generated in the panel remain supported.

## Fallback subdomain

Each campaign can set its own fallback host (for example
`files.workaccountshq.com` or just `files` which expands to
`files.workaccountshq.com`). It must be under the base domain and cannot
conflict with the dashboard or an existing lure hostname. The wildcard DNS and
certificate cover it automatically. Empty keeps `go.<baseDomain>`. Both the
custom host and the default go host serve the campaign.

## Resolution order

1. Explicit `?p=<provider>` (used by the fallback provider buttons).
2. Campaign `domain_map` override (exact domain match, e.g. `acme.com=google`).
3. Built-in consumer map: `gmail.com`/`googlemail.com` → `google`;
   Outlook/Hotmail/Live/MSN/Passport (and common regional variants) →
   `microsoft`; `163.com`/`126.com`/`yeah.net` → `netease`.
4. Optional MX lookup (`mx_lookup: true`) for custom domains, cached for 6 hours.
   A custom domain on Microsoft MX is routed to `microsoft-work` when configured.
5. Fallback page (`fallback_template`, default `provider-router`).

## Editable file-share fallback

The fallback is a file-share landing page with four built-in scenes plus an
uploadable background:

* `excel` - Microsoft 365 / Excel style file-share page with a crisp
  spreadsheet preview and Fluent form.
* `pdf` - Adobe Document Cloud style share page with a document preview panel.
* `drive` - Google Drive style share card with a top preview area and Material
  actions.
* `enterprise` - dark Microsoft OneDrive secure file-share card with a dark
  document preview.

Every visible piece of copy is editable from the Control Panel campaign editor:
brand, top-right note, file badge, file name, file details, shared-by, heading,
browser tab title, subtitle, email label/placeholder, button text, provider
section label, form note, footer, accent color, logo, blur (1-40 px) and dim
(1-95%). A custom background image (PNG, JPEG, WebP, GIF up to 4 MB) overrides
the theme scene and is served at `/c/<slug>/bg`. Custom CSS can override any
style. Providers are fully editable rows (key, label, URL, icon, hidden toggle,
order); Microsoft 365 is hidden by default while remaining available for
automatic routing. A blank provider row list is prevented server-side. Built-in
provider buttons use real brand marks (Google, Microsoft, Yahoo, iCloud, AOL,
Proton, Zoho, Yandex, GMX, mail.com, Mail.ru, QQ, 163, Fastmail) instead of
letter initials; common-provider rows without an explicit icon are matched to
their brand mark automatically. Each scene uses a white app top bar, crisp file
preview, clean file metadata row, focused sign-in form and provider choices in
the same modern style as the Adobe share and Google Drive redirect pages.
The background blur and dim controls still apply to the blurred theme scene
behind the card and to uploaded custom backgrounds. Mobile layouts stack cleanly
and respect reduced-motion settings.

## Fallback behaviour (unknown or unsupported providers)

When the email cannot be matched to a configured lure, the fallback page:

- records the email as a lead in `cfg/captures.jsonl` **and** as a `campaign`
  session (username = email, stage = email) so it appears in Sessions;
- shows the file-share page with the email pre-filled;
- when **dynamic provider capture** is enabled, submitting the email opens a
  second page with common provider buttons plus a custom email-service link
  field. Common providers are editable (Label | URL per line) and default to
  Yahoo, iCloud, AOL, Proton, Zoho, Yandex, GMX, mail.com, Mail.ru, QQ, 163 and
  Fastmail;
- if dynamic capture is disabled, known providers without a lure show a clean
  handoff to their real sign-in page and unknown domains keep the provider
  chooser.

### Dynamic provider capture

Submitting a provider link (or clicking a common provider) validates the URL
(HTTPS only, public host only, standard port, private/loopback/metadata IPs
blocked) and opens that real provider login page in a generic cast-mode BitM
session under `/c/<slug>/portal`. The session captures cookies for the
provider's domain family and periodically verifies them in a clean incognito
browser context created inside the same Chrome:

1. only provider-related cookies are replayed;
2. the verification tab navigates to the latest page URL;
3. the page is classified as `verified` (authenticated markers such as Inbox,
   Compose, Sign out), `needs_review` (page loaded without login form but no
   strong marker) or failed (login form/redirect still shown).

Login-page detection checks the URL host/path and visible password inputs before
body text, while authenticated mailbox markers override words such as
"password" that appear in message previews or settings. A `needs_review` result
is re-verified once the browser navigates to a mailbox page, so a completed
login still promotes and notifies.

Only `verified` promotes the session to `authenticated`, marks it usable, and
sends the normal dashboard/Telegram notification with the live BitM takeover
link. `needs_review` and `pending` appear as badges in the Sessions table.
Generic verification is heuristic; providers that block datacenter IPs or use
device-bound auth may require review. Dynamic sessions keep their Chrome profile
under `cfg/bitm-profiles/<token>` so the operator takeover link can resume the
live session or restore it after a restart.

## Clearing session history

The Dashboard Sessions page and the Control Panel server Management -> Sessions
tab both provide **Clear all**, alongside single-session delete and selected
bulk delete. Clearing removes the session rows and their captured tokens for the
current scope (all sessions for the admin view, only in-scope sessions for a
lure/phishlet-scoped viewer), drops deleted sessions from the live proxy maps,
updates the in-memory session cache, and recompacts the database. Overview
counts (total, authenticated, partial, active in the last 5 minutes, per-domain
and country statistics, top phishlets) and exports are recomputed from the
database on each request, so they stay in sync immediately after a deletion or
clear.

## Live links (BitM captures)

Every eligible BitM browser session now records a durable **Live link** entry in
the database separate from session/cookie rows. Only sessions that actually
captured cookies are stored: regular BitM logins after cookies are confirmed,
and dynamic captures only when verification is `verified` or `needs_review`.
Pending/failed sessions are not added. The registry is synchronised lazily
(throttled to once every two minutes) and prunes entries without cookies or
with rejected verification, removing their orphan browser profiles to keep CPU,
RAM and disk usage down. Existing authenticated profiles under
`cfg/bitm-profiles/` are recovered once; empty/invalid profiles are cleaned.

The Dashboard **Live links** tab lists saved links with recipient, provider,
live/verified/review status, copy/open actions, a label editor and individual or
bulk delete. Deleting a link closes its browser and removes its Chrome profile;
deleting sessions or using **Clear all** in Sessions only removes session
history and cookies and leaves live links and profiles intact. A takeover link
can still restore a saved profile after session history is cleared or the
engine restarts, and opening a link whose profile was explicitly deleted shows
a clear message instead of a bare 404.

## Multiple campaign links and workers.dev fronts

Each campaign keeps its primary `/c/<slug>` path and can now have additional
links with their own slug, optional subdomain, enabled toggle and Cloudflare
front settings. All links resolve to the same campaign providers, fallback page
and dynamic capture configuration, and per-email links can be generated for any
chosen link. Campaigns and links can also be published on the account's
`workers.dev` subdomain using the same Cloudflare token/front flow as redirect
pages: set the front to `on`, choose an optional workers.dev label, save, then
use **Deploy workers.dev**. The generated Worker forwards methods, query strings,
cookies and the client IP, maps `/c/...` and `/__bitm/...` back to the campaign
origin, and never caches. Theme selection in the Control Panel updates the
theme's preset copy (brand, file, colors, labels) so Adobe, Drive, Excel and
enterprise branding stay consistent; the server applies the same preset
migration when a theme changes without custom copy overrides.

## Post-capture document download

Each campaign can store a document (uploaded from the campaign editor, up to
25 MB) that is offered to the visitor only after credentials and cookies have
both been captured. No download button or file URL exists on the fallback page
before capture. After a provider confirms the login, the engine returns the
visitor to `/c/<slug>/ready?t=<campaign token>`; the ready page checks the
database for a matching session with a non-empty username/password, confirmed
auth cookies and `authenticated` stage (and `verified` status for dynamic BitM
captures). While waiting it shows a locked status page with no download button;
the document endpoint `/c/<slug>/file?t=...` independently re-checks the same
gate and serves the file as an attachment only when ready. This applies to
configured provider lures (proxy and BitM), dynamic provider captures and
workers.dev-fronted links. The ready/file paths never expose the stored file
path or name before verification.

## Logging and anti-GSB

* `extractParams` redacts `login_hint`, `email`, `token`, `pass`, `code`, and
  similar parameters; capture logs mask the local part (`ab***@domain`).
  BitM/engine URL logs also redact `Email`, `login_hint`, `cid`, `t`.
* Requests from scanner/link-preview user agents or blocked IPs take the normal
  anti-GSB 302 to `general.unauth_url` before campaign handling. Crawlers never
  see the fallback or token redirect.
* `go.<baseDomain>` uses the same wildcard certificate and port-80 → HTTPS rule as
  other redirect hosts; no Cloudflare Worker is required.
