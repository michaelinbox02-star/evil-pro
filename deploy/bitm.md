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
`libasound2t64`. Chrome runs with `--no-sandbox` because the service is root.

## Limits

Google's own JS drives things like the floating field label and inline
validation; without it the mirror hides the label once a field has text and the
rest updates on the next refresh. A very slow box pushes the browser towards the
screencast fallback.
