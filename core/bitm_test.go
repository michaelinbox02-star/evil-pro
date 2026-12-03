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
// The mirror must not let the vendor's scripts run and must keep assets
// resolvable, or the page either breaks or double-submits.
func TestBitmMirrorHTML(t *testing.T) {
	in := `<html><head><title>x</title>` +
		`<meta http-equiv="Content-Security-Policy" content="script-src 'self'">` +
		`<link rel="stylesheet" href="https://accounts.google.com/a.css">` +
		`<link rel="preload" as="script" href="https://accounts.google.com/a.js">` +
		`</head><body class="c"><script>var x = 1 < 2;</script><input id="identifierId"></body></html>`

	out := bitmMirrorHTML(in, "https://accounts.google.com/v3/signin/identifier?x=1")
	if strings.Contains(out, "<script") {
		t.Errorf("scripts must be stripped: %s", out)
	}
	if strings.Contains(out, "as=\"script\"") {
		t.Errorf("script preloads must be stripped: %s", out)
	}
	if strings.Contains(out, "Content-Security-Policy") {
		t.Errorf("vendor CSP must be stripped: %s", out)
	}
	if !strings.Contains(out, `<base href="https://accounts.google.com/">`) {
		t.Errorf("a base is required for vendor assets: %s", out)
	}
	if !strings.Contains(out, "a.css") || !strings.Contains(out, `class="c"`) {
		t.Errorf("styles and body attributes must survive: %s", out)
	}

	rec := httptest.NewRecorder()
	_ = rec
}

func TestBitmShellServed(t *testing.T) {
	m := &BitmManager{p: &HttpProxy{}}

	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://accounts.example.com/lure", nil), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"/__bitm/ws", "<canvas", "sessionStorage"} {
		if !strings.Contains(body, want) {
			t.Errorf("shell is missing %q", want)
		}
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
