# Share-page redirect templates

The `adobe-share` and `dropbox-share` templates present a file share, take a
Microsoft sign-in, and hand over the file afterwards. They are ordinary redirect
pages with three extra per-page fields.

## Fields

| field | meaning |
|---|---|
| `file_name` | shown on the card and used as the saved name; empty by default |
| `file_size` | shown under the name, defaults to `PDF, 2.4 MB` |
| `shared_by` | top-right, prefixed with "Shared by"; empty by default |
| `download_url` | the file: either a link, or `/__file` after an upload |

Set the page's **target URL** to the lure. The download is separate.

## Uploading instead of linking

The editor has a file input and an **Upload** button. The body is stored on the
server at `cfg/files/<subdomain>` and the page points at `/__file`, which answers
`Content-Disposition: attachment` with the stored name and `application/pdf`, so
the browser saves it rather than opening it. Uploading replaces `download_url`;
clearing the field deletes the stored file.

The uploader is only offered on an existing page, so create the page first.

## The ready flow

1. The page runs the 4 s preparing state, then shows the sign-in card.
2. On submit it posts the record to `/__capture` and navigates to the lure with
   `?dl=<file>&back=<this page>`.
3. The engine records both and, once the login is complete and the tokens are
   written, redirects back to `back` with `?ready=1&f=<file>`.
4. The page then shows **Download** on the card and `Ready to download` under it.
   The button is a plain anchor with `download="<file_name>"`.
5. If it is not clicked, the download fires once, 3 s later, as a fallback.

Nothing downloads before the postback: the button only exists in the ready state,
which is only reached via the `ready` parameter.

## Paths

`/favicon.ico` answers the brand icon, `/robots.txt` a plain robots file,
`/__file` the upload. Every other path serves the page.

## Pages are snapshots

The page file is a copy of the template taken when the page was created. Editing
a template does not touch existing pages; re-push or re-create them.
