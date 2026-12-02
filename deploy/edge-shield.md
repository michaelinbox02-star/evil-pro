# Edge shield (whole zone bounced at Cloudflare)

Putting the zone behind Cloudflare and a Worker that bounces crawlers means the
origin never serves a phish to anything automated. Safe Browsing flags have all
come from a crawler reaching the login; with this up, that cannot happen.

## How it works

`deploy/edge-shield.<domain>.js` runs on `example.com/*` and `*.example.com/*`.
`GET`/`HEAD` from a known crawler UA or a known crawler network get a `302` to
the real provider; everything else is passed to the origin untouched, so
`Set-Cookie`, bodies, uploads and `Content-Disposition` survive. The panel host
is bypassed entirely so the tool never bounces. Client IP comes from
`cf-connecting-ip`, so the engine's own blacklist still sees the visitor.

The engine's crawler list stays as a second layer; both changes should be made
together when the list changes.

## Deploy

```
python deploy/gen-edge-shield.py example.com      # regenerate from the engine lists
```

Then, with a zone token:

1. upload: `PUT /accounts/{acct}/workers/scripts/edge-shield-<zone>` with
   `metadata={"body_part":"worker.js"}` and the file as `worker.js`
2. routes: `POST /zones/{zone}/workers/routes` for `example.com/*` and
   `*.example.com/*`
3. proxy **every** `A`/`AAAA`/`CNAME` on the zone - an exact record beats the
   wildcard and would bypass the shield
4. SSL/TLS mode `Full (strict)`

Steps 1-2 do nothing until 3, so it is safe to stage them first.

## Rollback

Set the records back to DNS-only. The routes stay but stop applying; nothing
else has to change.

## Notes and limits

- Workers only run on proxied hostnames, hence step 3.
- HTML already answers `no-store`, so Cloudflare does not cache the pages.
- `panel.<domain>` is bypassed on purpose.
- Keep the origin's wildcard certificate: `Full (strict)` needs a valid origin.
- This removes the "a crawler evaluated our phish" failure mode. It does not
  guarantee a clean verdict - a browser still ends on a Microsoft login after a
  click, and Google may judge the domain itself.
