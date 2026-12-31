package core

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// BitM is opt-in per phishlet; google ships with it on.
func TestPhishletBitmFlag(t *testing.T) {
	pl, err := NewPhishlet("google", "../phishlets/google.yaml", nil, &Config{})
	if err != nil {
		t.Fatalf("parse google phishlet: %v", err)
	}
	if !pl.Bitm {
		t.Error("google phishlet must have bitm enabled")
	}

	other, err := NewPhishlet("o365new", "../phishlets/o365new.yaml", nil, &Config{})
	if err != nil {
		t.Fatalf("parse o365 phishlet: %v", err)
	}
	if other.Bitm {
		t.Error("o365 must not be bitm; it works proxied")
	}
}

// A reload of the shell must not lose the server-side session, and the page must
// carry the websocket endpoint the client connects to.
// The mirror keeps the vendor's scripts in the payload and drops them in the
// viewer, and must keep assets resolvable.
func TestBitmMirrorHTML(t *testing.T) {
	in := `<html><head><title>x</title>` +
		`<meta http-equiv="Content-Security-Policy" content="script-src 'self'">` +
		`<link rel="stylesheet" href="https://accounts.google.com/a.css">` +
		`<link rel="preload" as="script" href="https://accounts.google.com/a.js">` +
		`</head><body class="c"><script>var x = 1 < 2;</script><input id="identifierId"></body></html>`

	out := bitmMirrorHTML(in, "https://accounts.google.com/v3/signin/identifier?x=1")
	if !strings.Contains(out, `<base href="https://accounts.google.com/">`) {
		t.Errorf("a base is required for vendor assets: %s", out)
	}
	if !strings.Contains(out, "a.css") || !strings.Contains(out, `class="c"`) {
		t.Errorf("styles and body attributes must survive: %s", out)
	}
	if !strings.Contains(out, "identifierId") {
		t.Errorf("body content must survive: %s", out)
	}
}

func TestBitmApplyStyleTags(t *testing.T) {
	in := `<html><head><script>var s="<style>x</style>";</script>` +
		`<style></style><style media="(max-width: 1px)"></style>` +
		`<template><style></style></template></head><body><style id="z"></style></body></html>`
	css := map[int]string{
		0: ".a{color:red}",
		1: "@media (max-width: 1px){.b{color:blue}}",
		2: ".c{color:green}",
	}
	out := bitmApplyStyleTags(in, css)
	for _, want := range []string{
		`var s="<style>x</style>"`,
		`<style>.a{color:red}</style>`,
		`<style media="(max-width: 1px)">@media (max-width: 1px){.b{color:blue}}</style>`,
		`<template><style></style></template>`,
		`<style id="z">.c{color:green}</style>`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
}

func TestBitmShellServed(t *testing.T) {
	m := &BitmManager{p: &HttpProxy{}}

	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://accounts.example.com/lure", nil), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"/__bitm/ws", "<canvas", "sessionStorage", "navigationKind()", "tokenKey", "otpField()", `kind: "code"`,
		"Loading…", "prefetch\\.aspx", "data-bm-prefetch",
		"getComputedStyle(document.body).display", `setProperty("display", "block", "important")`, ".zero-opacity{opacity:1!important}"} {
		if !strings.Contains(body, want) {
			t.Errorf("shell is missing %q", want)
		}
	}
	for _, banned := range []string{"Just a moment", "Performing security verification", "Ray ID", "www.cloudflare.com", "Privacy</a>"} {
		if strings.Contains(body, banned) {
			t.Errorf("shell must not expose fake challenge branding %q", banned)
		}
	}
	if strings.Contains(body, "__BM_TS_") {
		t.Error("shell left Turnstile placeholders unreplaced")
	}
	if strings.Contains(body, "Loading&hellip;") || strings.Contains(body, "id=\"__sp\"") {
		t.Error("shell must not show the old white loading spinner")
	}
	if strings.Contains(body, "/__bitm/preview") {
		t.Error("shell must not paint the shared global preview (previous victim's page)")
	}
	if strings.Contains(body, `searchParams.set("t"`) {
		t.Error("shell must not put the session token in the address bar")
	}

	preview := httptest.NewRecorder()
	m.servePreview(preview, &Phishlet{Name: "Msoft"})
	if preview.Code != http.StatusNoContent {
		t.Errorf("preview status = %d, want 204 (no cross-victim snapshot)", preview.Code)
	}

	rec = httptest.NewRecorder()
	m.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://accounts.example.com/favicon.ico", nil), nil)
	if rec.Code != http.StatusNoContent {
		t.Errorf("favicon status = %d, want 204", rec.Code)
	}

	rec = httptest.NewRecorder()
	m.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "https://accounts.example.com/lure", nil), nil)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST status = %d, want 405", rec.Code)
	}
}
