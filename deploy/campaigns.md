# Universal campaign links

A universal campaign gives every recipient one link shape while routing each
visitor to the sign-in experience that matches their email provider:

```
https://go.<baseDomain>/c/<slug>?t=<opaque-token>
```

The recipient email is **never** placed in the URL or logs. The `t` parameter is
an AES-256-GCM encrypted, authenticated payload containing the lower-cased email,
campaign slug and expiry. The key is derived from `general.campaign_secret`, which
is generated randomly (32 bytes) and persisted on first use. Treat `config.json`
as sensitive; rotating the secret invalidates all outstanding tokens.

## Resolution order

1. Explicit `?p=<provider>` (used by the fallback page buttons).
2. Campaign `domain_map` override (exact domain match, e.g. `acme.com=google`).
3. Built-in consumer map: `gmail.com`/`googlemail.com` → `google`;
   `outlook.com`/`hotmail.com`/`live.com`/`msn.com`/`passport.com` → `microsoft`.
4. Optional MX lookup (`mx_lookup: true`) for custom domains, cached for 6 hours.
5. Fallback template (`fallback_template`, default `provider-router`) which lists
   the configured providers. Unknown or expired tokens render this page too, so a
   visitor can still choose a provider; the expired token is not associated.

If a valid token is present, the redirect appends `?cid=<token>` to the provider
destination and sets an HttpOnly, Secure, SameSite=Lax cookie `__bitm_campaign`
scoped to `.<baseDomain>` (24 h, or remaining token lifetime if shorter). The
proxy/BitM session stores `campaign` and `lead_email` in the session's `custom`
fields, and the cookie is the preferred source on subsequent hops. The opaque
`cid` is the only campaign marker in the redirect URL.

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
    "microsoft-work": {"label": "Microsoft 365", "url": "https://login.<baseDomain>/auth/login"}
  },
  "provider_order": ["google", "microsoft", "microsoft-work"],
  "domain_map": {},
  "mx_lookup": true,
  "fallback_template": "provider-router",
  "expire_days": 30
}
```

Generate links:

```http
POST /api/v1/campaigns/<slug>/link
{"email": "person@example.com"}      # one encrypted link
{"emails": ["a@gmail.com", "..."]}   # bulk, up to 5000
{}                                   # generic link, visitor picks provider
```

The control panel exposes the same operations under **Campaigns** on a server
page. The fallback template must be a redirect template containing the
`__PROVIDERS__` slot (only `provider-router` by default).

## Logging and anti-GSB

* `extractParams` logs `email`/`token`/`pass`/`code` parameters as `<redacted>`;
  capture logs mask the local part (`ab***@domain`). Session custom metadata is
  operator-only and never written to URLs or HTTP logs.
* Requests from scanner/link-preview user agents or blocked IPs take the normal
  anti-GSB 302 to `general.unauth_url` before campaign handling, exactly like the
  other lures. Crawlers never see the fallback or token redirect.
* `go.<baseDomain>` uses the same wildcard certificate and port-80 → HTTPS rule as
  other redirect hosts; no Cloudflare Worker is required.
