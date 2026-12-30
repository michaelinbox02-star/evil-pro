# Share-page redirect templates

`adobe-share`, `adobe-google`, `dropbox-share`, `gdrive-share` and `file-signin`
present a document/file preview and then hand off explicitly to the real provider
sign-in lure. The share templates do not embed a provider login form; they show
the progress/ready flow and redirect to the page's **target URL**, which should be
the provider lure (for example `https://accounts.<baseDomain>/<lure-path>`).

## Fields

| field | meaning |
|---|---|
| `file_name` | shown on the card and used as the saved name; empty by default |
| `file_size` | shown under the name (`PDF, 2.4 MB` style) |
| `shared_by` | top-right, prefixed with "Shared by"; empty by default |
| `download_url` | the file: either a link, or `/__file` after an upload |

The target URL is passed to the template's JavaScript with proper escaping and is
validated in the browser (`http(s)://` or a same-origin path). Per-page overrides
for filename/size/sharer win over template defaults.

## Uploading instead of linking

The editor has a file input and an **Upload** button. The body is stored on the
server at `cfg/files/<subdomain>` and the page points at `/__file`, which answers
`Content-Disposition: attachment` with the stored name and `application/pdf`, so
the browser saves it rather than opening it. Uploading replaces `download_url`;
clearing the field deletes the stored file.

The uploader is only offered on an existing page, so create the page first.

## Flow

1. The page runs the preparing/progress state (template `delay`), then reveals the
   ready action (and the `/__file` download when configured).
2. Clicking the primary button hands off to the target lure. The `file-signin`
   template can carry an optional `?email=`/`?login_hint=` from the landing URL to
   the target as `login_hint`.
3. Share templates accept `?f=`/`?dl=` overrides for the download URL and pass
   `dl`/`back` query parameters through to the target when present.
4. Turnstile, when enabled, is injected in place of `__ts_slot__` and gates the
   handoff via `window.__tsPending`/`window.__tsGo`.
5. The upload endpoint `/__file` serves the stored file with
   `Content-Disposition: attachment`.

## Paths

`/favicon.ico` answers the brand icon, `/robots.txt` a plain robots file,
`/__file` the upload. Every other path serves the page.

## Templates are rendered live

Redirect pages with a `template` field render from the embedded template on each
request, so template fixes reach existing pages immediately. Custom HTML pages
(`template` empty) keep using their uploaded file in `cfg/redirects/`.
