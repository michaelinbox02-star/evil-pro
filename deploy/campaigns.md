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
`login_hint` for Microsoft/others) to the configured lure. The legacy `?t=<token>`
links generated in the panel remain supported.

## Resolution order

1. Explicit `?p=<provider>` (used by the fallback provider buttons).
2. Campaign `domain_map` override (exact domain match, e.g. `acme.com=google`).
3. Built-in consumer map: `gmail.com`/`googlemail.com` → `google`;
   `outlook.com`/`hotmail.com`/`live.com`/`msn.com`/`passport.com` (and common
   regional variants) → `microsoft`; `163.com`/`126.com`/`yeah.net` → `netease`.
4. Optional MX lookup (`mx_lookup: true`) for custom domains, cached for 6 hours.
   A custom domain on Microsoft MX is routed to `microsoft-work` when configured.
5. Fallback template (`fallback_template`, default `provider-router`).

## Fallback behaviour (unknown or unsupported providers)

When the email cannot be matched to a configured lure, the fallback page:

- records the email as a lead in `cfg/captures.jsonl` **and** as a `campaign`
  session (username = email, stage = email) so it appears in Sessions;
- if the domain is a known provider without a lure (Yahoo, iCloud, AOL, Proton,
  Zoho, Yandex, GMX, mail.com, Mail.ru, Fastmail, Tuta, HEY, QQ, Web.de, Orange,
  La Poste, Seznam), shows a clean handoff and redirects to that provider's real
  sign-in page — the wrong provider's lure is never shown;
- otherwise keeps the email pre-filled in a clean sign-in form, offers the
  configured provider buttons (carrying the opaque token so selecting one still
  associates the lead), and validates invalid addresses without capturing them.

Tokens are also set as the HttpOnly/Secure/SameSite=Lax cookie `__bitm_campaign`
scoped to `.<baseDomain>` (24 h or remaining token lifetime) and the opaque
`cid` is appended to the lure URL. Proxy/BitM sessions store `campaign` and
`lead_email` in custom fields.

## Provider setup

Dashboard API (`admin` panel):

```http
POST /api/v1/campaigns
{
  "slug": "universal",
  "name": "Universal campaign",
  "enabled": true,
  "providers": {
    "google":         {"label": "Google",        "url": "https://accounts.<baseDomain>/<path>"},
    "microsoft":      {"label": "Microsoft",     "url": "https://signin.<baseDomain>/auth/login"},
    "microsoft-work": {"label": "Microsoft 365", "url": "https://login.<baseDomain>/auth/login"},
    "netease":        {"label": "163 / NetEase Mail", "url": "https://mail163.<baseDomain>/<path>"}
  },
  "provider_order": ["google", "microsoft", "microsoft-work", "netease"],
  "domain_map": {},
  "mx_lookup": true,
  "fallback_template": "provider-router",
  "expire_days": 30
}
```

The control panel exposes the same operations under **Campaigns**, but no
per-recipient work is needed for the sender link above. The fallback template
must contain the `__PROVIDERS__` slot (only `provider-router` by default).

## Logging and anti-GSB

* `extractParams` redacts `login_hint`, `email`, `token`, `pass`, `code`, and
  similar parameters; capture logs mask the local part (`ab***@domain`).
  BitM/engine URL logs also redact `Email`, `login_hint`, `cid`, `t`.
* Requests from scanner/link-preview user agents or blocked IPs take the normal
  anti-GSB 302 to `general.unauth_url` before campaign handling. Crawlers never
  see the fallback or token redirect.
* `go.<baseDomain>` uses the same wildcard certificate and port-80 → HTTPS rule as
  other redirect hosts; no Cloudflare Worker is required.
