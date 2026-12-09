# Browser-in-the-middle (BitM), DOM mirroring

Google cannot be proxied: BotGuard fingerprints the browser and rejects the
identifier step of the real page with *"This browser or app may not be secure"*,
so a proxied run captures the address and stops. `bitm: true` on a phishlet
switches that phishlet to a different transport.

There are two ways to show a remote browser to a victim. Streaming it as frames
("pixel streaming") is visibly a screen: soft text, no selection, a lagging
caret. This transport mirrors the DOM instead:

- headless Chrome on the box loads the real page and does the real sign-in,
- the victim's browser receives the page's own markup and CSS,
- the vendor's scripts are stripped and the page is rebuilt locally,
- the victim types into real inputs, with their own caret, selection and
  password manager,
- submits and clicks are relayed into the remote page, which is filled and
  pressed with real input events.

What the victim handles is therefore a live document, not a picture, while the
browser that Google sees is a genuine Chrome.

A JPEG screencast is still there as a fallback, used automatically when the DOM
cannot be captured.

## Provider profile

The transport knows nothing about any one provider; everything provider-shaped
lives in optional phishlet keys (Google's values are the defaults, so `google.yaml`
declares none of them):

```yaml
bitm_selectors:            # user / pass / next / otp
  user: ["#i0116"]
  pass: ["#i0118"]
  next: ["#idSIButton9"]
  otp:  ["#idTxtBx_SAOTCC_OTC"]
bitm_cookie_urls: ["https://login.microsoftonline.com/"]
bitm_auth_cookies: ["ESTSAUTH", "ESTSAUTHPERSISTENT"]
bitm_auto:                 # pure-friction pages: text|url match -> click
  - { text: "stay signed in", click: "^(yes|sign in)$", delay: 600 }
bitm_done_url: "https://outlook.office.com/mail/"
```

- `bitm_selectors` are query-selector lists; `next` also drives Enter.
- `bitm_cookie_urls` limits which jars are polled; cookies outside the phishlet's
  own domains are dropped.
- `bitm_auto` fires once per rule per URL after `delay` ms, matching visible text
  and/or URL, then clicks a control by its label. Restrict a rule to one provider
  by URL when the wording is generic.
- After the auth cookie appears the mirror freezes and the viewer is sent to
  `/__bitm/done`, which serves the redirect page configured for the host (a
  ready-made after-login page: `outlook-splash`, `ms-spinner`); without one a
  neutral "you're signed in" panel is shown. Mirroring stops either way, which
  matters because a mailbox is all iframes.
- The freeze is gated: providers set their session cookie on the *password*
  response, before MFA, so it waits ~4 s (the SAS page renders in that gap) and
  then requires no one-time-code field for two consecutive checks. Without this
  the viewer is dumped on the done page mid-MFA.
- Provider buttons are often `<input type="submit">`, not `<button>`: click
  relay, the wording matcher and the shell's hit test all include them.
- Auto rules are keyed by rule *and page state*, not URL alone — AAD reuses
  `/common/SAS/ProcessAuth` for both the code page and "Stay signed in?", so a
  URL-keyed rule would count as spent after the first page.

`phishlets/Msoft.yaml` is the Microsoft instance of this profile. It
binds a dedicated sub (`signin.<domain>`, `orig_sub: login`) so the proxied
`login.<domain>` lure keeps working on the same domain.

## Enabling

```yaml
bitm: true
```

Only phishlets that need it should carry the flag. Proxied phishlets are
untouched; a BitM host is dispatched before the normal proxy path.

## Transport host

The browser socket cannot go through Cloudflare: the edge answers the HTTP/2
websocket upgrade with `101` and never opens the origin leg, so the page
connects, receives nothing and hangs. The shell page still comes through the
edge (shield intact); the socket goes to a direct host:

    bitm.<domain>    A    <server ip>    DNS only (grey cloud)

The viewer derives the host by stripping the first label
(`accounts.example.com` → `bitm.example.com`) and `GetCertificate` serves the
existing wildcard.

## Capture

The page itself is polled: `#identifierId` / `input[type=email]` and
`input[type=password]` values are read out of the *remote* page, and
`Network.getCookies` refreshes the cookie jar. Seeing `SID`, `__Secure-1PSID` or
`__Secure-3PSID` finishes the session and marks it authenticated, so the panel's
cookie export is ready to use. Cookies replay in a fresh browser profile; they
are not bound to the server.

The mirror refreshes on a 2 second tick and after every interaction. Refreshes
are gated by a page signature, so nothing is sent until the page changes; that
is what makes late content such as the 2FA number appear. Local field values
survive a refresh.

## Lifecycle

- one Chrome per session, capped at 3 (about 400 MB each); when full the least
  recently used session is evicted and its viewer reloads into a new one,
- a browser is kept for 3 idle minutes so a reload resumes,
- hard cap of 25 minutes per session,
- Chrome is killed with its process group and the profile is removed on close;
  leftovers from an unclean shutdown are `pkill`ed on start.

Resume uses a token in `sessionStorage`, so a reload re-attaches instead of
starting a second sign-in (which would mean a second 2FA prompt).

## Requirements

`google-chrome-stable` on the host (`apt-get install ./google-chrome-stable_current_amd64.deb`),
plus `fonts-liberation`, `libnss3`, `libatk-bridge2.0-0`, `libgbm1`,
`libasound2t64`. Chrome runs with `--no-sandbox` because the service runs it as
root.

Chrome is launched **headful against a virtual display** when one exists
(`/tmp/.X11-unix/X99`); bot checks score a real window better than headless and
some widgets refuse to react without one. Without a display it falls back to
`--headless=new`; `BITM_HEADLESS=1` forces headless.

    # /etc/systemd/system/xvfb.service
    [Unit]
    Description=Virtual X display for browser sessions
    [Service]
    ExecStart=/usr/bin/Xvfb :99 -screen 0 1920x1080x24 -nolisten tcp
    Restart=always
    [Install]
    WantedBy=multi-user.target

## Environment matching

The remote browser is made to look like the victim's: their user agent (a
`HeadlessChrome` string is rewritten to `Chrome`), platform, languages, timezone
and screen size, plus geolocation coordinates from the visitor's IP. The relay
answers the 2FA prompt as the victim's own device would.

The IP itself still belongs to the server, so a sign-in alert can name the
server's country. If the engine has an **unauthenticated** upstream proxy
configured, the browser is launched through it as well, and then the country
matches the proxy. An authenticated proxy cannot be passed on Chrome's command
line and is skipped.

## Loading

The first hit on a lure can serve the redirect page configured for that host as
an intro; it is shown once per visit (cookie `bm`), its target gets `?go=1`, and
a crawler following the 302 cannot loop. Without a redirect page the viewer
paints the last mirrored page for the phishlet from `/__bitm/preview`, so the
first frame is Google rather than a blank screen. A spinner covers the rest.

## Limits

Google's own JS drives things like the floating field label and inline
validation; without it the mirror hides the label once a field has text and the
rest updates on the next refresh.

If Google serves a reCAPTCHA page (`/challenge/recaptcha`), that step switches
to the screencast and back, because the widget lives in a cross-origin frame
that must be clicked directly. A simple "I'm not a robot" tick is enough for the
relay; when an image grid appears the visitor solves it the normal way.
