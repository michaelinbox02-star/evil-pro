# Browser-in-the-middle (BitM)

Google cannot be proxied: BotGuard fingerprints the browser and rejects the
identifier step of the real page with *"This browser or app may not be secure"*,
so a proxied run captures the address and stops. `bitm: true` on a phishlet
switches that phishlet to a different transport:

- the victim gets a page on our host with a browser chrome (address bar, canvas),
- the page is a JPEG screencast of headless Chrome on the box,
- mouse, wheel, keyboard and paste are forwarded into that Chrome,
- Chrome talks to the real site from the server with its own fingerprint.

BotGuard and device-bound sessions therefore see a genuine browser, and the
capture is real: username, password and the full cookie jar, including
`SID`/`__Secure-1PSID`/`__Secure-3PSID`.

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

The shell derives the host by stripping the first label
(`accounts.example.com` → `bitm.example.com`) and `GetCertificate` serves the
existing wildcard. If the wildcard is not loaded, the edge answers the request
first and this stays invisible.

## Lifecycle

- one Chrome per session, capped at 2 (a session peaks around 500 MB),
- when full, the least recently used session with no viewer is evicted,
- a browser is kept for 3 idle minutes so a reload resumes,
- hard cap of 25 minutes per session,
- Chrome and its profile directory are removed on close; leftovers from an
  unclean shutdown are `pkill`ed on start.

Resume is done with a token in `sessionStorage`, so a reload re-attaches instead
of starting a second sign-in (which would mean a second 2FA prompt).

## Capture

The page itself is polled every two seconds: `#identifierId` / `input[type=email]`
and `input[type=password]` values go straight into the session, and
`Network.getCookies` refreshes the cookie jar. Seeing `SID`, `__Secure-1PSID` or
`__Secure-3PSID` finishes the session and marks it authenticated, so the panel's
cookie export is ready to use.

Cookies replay in a fresh browser profile; they are not bound to the server.

## Requirements

`google-chrome-stable` on the host (`apt-get install ./google-chrome-stable_current_amd64.deb`),
plus `fonts-liberation`, `libnss3`, `libatk-bridge2.0-0`, `libgbm1`,
`libasound2t64`. Chrome runs with `--no-sandbox` because the service is root.
