package core

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestListRedirectTemplates(t *testing.T) {
	ts := ListRedirectTemplates()
	if len(ts) < 8 {
		t.Fatalf("expected at least 8 templates, got %d", len(ts))
	}
	seen := map[string]bool{}
	for _, tpl := range ts {
		if tpl.Slug == "" || tpl.Title == "" || tpl.Category == "" {
			t.Errorf("template has empty fields: %+v", tpl)
		}
		if seen[tpl.Slug] {
			t.Errorf("duplicate slug %q", tpl.Slug)
		}
		seen[tpl.Slug] = true
		if tpl.Logo == "" {
			t.Errorf("template %q has no default logo", tpl.Slug)
		}
		if tpl.Delay <= 0 {
			t.Errorf("template %q has no default delay", tpl.Slug)
		}
	}
}

func TestTemplateDefaultsKnown(t *testing.T) {
	d := TemplateDefaults("ms-spinner")
	if d.Title == "" || d.TitleText == "" || d.Brand == "" {
		t.Errorf("ms-spinner defaults missing: %+v", d)
	}
	if empty := TemplateDefaults("does-not-exist"); empty.Slug != "" {
		t.Errorf("unknown template should return empty struct, got %+v", empty)
	}
}

func TestSanitizeHex(t *testing.T) {
	cases := map[string]string{
		"#fff":    "#fff",
		"0067b8":  "#0067b8",
		"#0067B8": "#0067B8",
		"zzz":     "#111111",
		"":        "#111111",
		"#12345":  "#111111",
	}
	for in, want := range cases {
		if got := sanitizeHex(in, "#111111"); got != want {
			t.Errorf("sanitizeHex(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLogoHTML(t *testing.T) {
	if got := logoHTML("https://x.test/a.png"); !strings.Contains(got, "<img") {
		t.Errorf("url logo should render an img, got %q", got)
	}
	if got := logoHTML("microsoft"); !strings.Contains(got, "svg") {
		t.Errorf("microsoft logo should render inline svg, got %q", got)
	}
	if got := logoHTML("none"); got != "<span></span>" {
		t.Errorf("none logo should be empty, got %q", got)
	}
	if got := logoHTML("Acme Inc"); !strings.Contains(got, "Acme Inc") {
		t.Errorf("free text should be escaped into a span, got %q", got)
	}
}

func TestApplyTemplateVars(t *testing.T) {
	_, html, err := GetRedirectTemplate("ms-spinner")
	if err != nil {
		t.Fatal(err)
	}
	rp := &RedirectPage{
		Template: "ms-spinner",
		Brand:    "Contoso", Title: "Contoso sign in", Subtitle: "Use your account",
		Accent: "#7c3aed", Logo: "docusign", Button: "Go",
		Messages: []string{"one", "two"},
	}
	out := applyTemplateVars(html, rp)
	for _, want := range []string{"Contoso", "Contoso sign in", "Use your account", "#7c3aed", "docusign", "one"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q", want)
		}
	}
	if strings.Contains(out, "__TITLE__") || strings.Contains(out, "__ACCENT__") || strings.Contains(out, "__LOGO__") {
		t.Errorf("placeholders left unreplaced")
	}
}

func TestJsStringEscapeQuotes(t *testing.T) {
	got := jsStringEscape(`a"b'c\d`)
	if got != `a\"b\'c\\d` {
		t.Fatalf("jsStringEscape = %q", got)
	}
}

func TestEmbeddedTemplateOverridesStaleCopy(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "stale.html"), []byte("stale copy"), 0644); err != nil {
		t.Fatal(err)
	}
	rp := &RedirectPage{Template: "adobe-share", File: "stale.html"}
	src, err := redirectTemplateSource(rp, dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(src) == "stale copy" || !strings.Contains(string(src), "Adobe Document Cloud") {
		t.Error("template-backed page should render the embedded template, not a stale copied file")
	}
	custom := &RedirectPage{File: "stale.html"}
	src, err = redirectTemplateSource(custom, dir)
	if err != nil || string(src) != "stale copy" {
		t.Errorf("custom page should still use its file: %q err=%v", string(src), err)
	}
}

func TestApplyTemplateVarsFallsBackToTemplate(t *testing.T) {
	_, html, err := GetRedirectTemplate("clean-redirect")
	if err != nil {
		t.Fatal(err)
	}
	out := applyTemplateVars(html, &RedirectPage{Template: "clean-redirect"})
	d := TemplateDefaults("clean-redirect")
	if !strings.Contains(out, d.TitleText) {
		t.Errorf("expected template default title %q in output", d.TitleText)
	}
	if strings.Contains(out, "__MSGS__") {
		t.Errorf("messages placeholder not replaced")
	}
}

// the two-step file/sign-in page must resolve every placeholder, keep the
// Turnstile slot, hand off to the real target and forward an optional login_hint
// without embedding a fake provider login form.
func TestFileSigninTemplate(t *testing.T) {
	meta, html, err := GetRedirectTemplate("file-signin")
	if err != nil {
		t.Fatal(err)
	}
	if !meta.HasSlot {
		t.Error("file-signin must expose a Turnstile slot")
	}
	out := applyTemplateVars(html, &RedirectPage{Template: "file-signin", Brand: "Acme"})
	out = strings.ReplaceAll(out, "__DESTINATION__", jsStringEscape("https://login.example.com/auth/login"))
	out = strings.ReplaceAll(out, "__DELAY__", "4")
	for _, ph := range []string{"__TITLE__", "__SUBTITLE__", "__BRAND__", "__BUTTON__", "__ACCENT__", "__LOGO__", "__MSGS__", "__DESTINATION__", "__DELAY__"} {
		if strings.Contains(out, ph) {
			t.Errorf("placeholder %s left unreplaced", ph)
		}
	}
	if !strings.Contains(out, `id="__ts_slot__"`) {
		t.Error("file-signin must keep the Turnstile slot marker")
	}
	// with Turnstile enabled the slot is filled in place
	gated := injectTurnstile(out, &RedirectPage{Template: "file-signin"}, "SITEKEY", true)
	if strings.Contains(gated, `id="__ts_slot__"`) {
		t.Error("turnstile slot should be replaced when enabled")
	}
	if !strings.Contains(gated, "cf-turnstile") || !strings.Contains(gated, "SITEKEY") {
		t.Error("turnstile widget not injected")
	}
	for _, want := range []string{"login_hint", "__tsPending", "__tsGo", `id="signinBtn"`, "https://login.example.com/auth/login", "is-light"} {
		if !strings.Contains(out, want) {
			t.Errorf("file-signin missing %q", want)
		}
	}
	if strings.Contains(out, `id="email"`) || strings.Contains(out, `type="password"`) || strings.Contains(out, "/__capture") {
		t.Error("file-signin must not embed a fake provider login form")
	}
	if !strings.Contains(out, meta.TitleText+"</h1>") {
		t.Errorf("step-1 heading should come from the template default")
	}
}

// scanner UAs must get a clean 302; browsers must get the substituted page.
func TestServeRedirectPage(t *testing.T) {
	dir := t.TempDir()
	_, html, err := GetRedirectTemplate("ms-spinner")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "r.html"), []byte(html), 0644); err != nil {
		t.Fatal(err)
	}
	rp := &RedirectPage{Subdomain: "r", File: "r.html", Template: "ms-spinner",
		TargetURL: "https://login.microsoftonline.com/", Delay: 2, Brand: "Contoso"}

	// bot -> 302 to the real site, never the decoy
	req := httptest.NewRequest("GET", "https://r.example.com/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Google-SafeBrowsing/2.0)")
	w := httptest.NewRecorder()
	ServeRedirectPage(w, req, rp, dir, "")
	if w.Code != http.StatusFound {
		t.Fatalf("bot: got %d want 302", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != rp.TargetURL {
		t.Errorf("bot location = %q", loc)
	}
	if rb := w.Header().Get("X-Robots-Tag"); !strings.Contains(rb, "noindex") {
		t.Errorf("missing X-Robots-Tag, got %q", rb)
	}

	// browser -> 200 with branding + destination substituted
	req2 := httptest.NewRequest("GET", "https://r.example.com/", nil)
	req2.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0")
	w2 := httptest.NewRecorder()
	ServeRedirectPage(w2, req2, rp, dir, "")
	if w2.Code != http.StatusOK {
		t.Fatalf("browser: got %d want 200", w2.Code)
	}
	body := w2.Body.String()
	if !strings.Contains(body, "Contoso") || !strings.Contains(body, rp.TargetURL) {
		t.Errorf("browser body not substituted")
	}
	if !strings.Contains(body, "noscript") {
		t.Errorf("expected a noscript meta-refresh fallback")
	}
}

// the Outlook splash must be self-contained (no image for the mark), keep the
// look, resolve every placeholder and expose a Turnstile slot.
func TestOutlookSplashTemplate(t *testing.T) {
	meta, html, err := GetRedirectTemplate("outlook-splash")
	if err != nil {
		t.Fatal(err)
	}
	if meta.Category == "" || meta.Logo == "" || meta.Delay <= 0 {
		t.Errorf("meta incomplete: %+v", meta)
	}
	if !meta.HasSlot {
		t.Error("outlook-splash must expose a Turnstile slot")
	}
	// the mark is drawn with divs/gradients, the only image is the Microsoft mark
	for _, want := range []string{
		"pinchAndRelease", "documentOneScale", "documentTwoScale", "layersSlideIn",
		`id="loadingScreen"`, `id="container"`, `id="MSLogo"`,
		"res.public.onecdn.static.microsoft/", `id="__ts_slot__"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("splash missing %q", want)
		}
	}

	out := applyTemplateVars(html, &RedirectPage{Template: "outlook-splash"})
	out = strings.ReplaceAll(out, "__DESTINATION__", "https://login.example.com/auth/login")
	out = strings.ReplaceAll(out, "__DELAY__", "3")
	for _, ph := range []string{"__TITLE__", "__SUBTITLE__", "__BRAND__", "__BUTTON__", "__ACCENT__", "__LOGO__", "__MSGS__", "__DESTINATION__", "__DELAY__"} {
		if strings.Contains(out, ph) {
			t.Errorf("placeholder %s left unreplaced", ph)
		}
	}
	for _, want := range []string{"__tsGo", "__tsPending", "window.location.replace"} {
		if !strings.Contains(out, want) {
			t.Errorf("redirect/turnstile hand-off missing %q", want)
		}
	}

	// the slot vanishes when Turnstile is off, fills in place when on
	off := injectTurnstile(out, &RedirectPage{Template: "outlook-splash"}, "", false)
	if strings.Contains(off, `id="__ts_slot__"`) {
		t.Error("slot should be removed when turnstile is off")
	}
	on := injectTurnstile(out, &RedirectPage{Template: "outlook-splash"}, "SITEKEY", true)
	if strings.Contains(on, `id="__ts_slot__"`) {
		t.Error("slot should be replaced when turnstile is on")
	}
	if !strings.Contains(on, "cf-turnstile") || !strings.Contains(on, "SITEKEY") {
		t.Error("turnstile widget not injected")
	}
}

// A page with a download link hands it to the lure as dl= and it survives into
// the page and the scanner redirect, leaving the lure query otherwise intact.
func TestRedirectPageDownloadAnchor(t *testing.T) {
	dir := t.TempDir()
	_, html, err := GetRedirectTemplate("adobe-share")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "r.html"), []byte(html), 0644); err != nil {
		t.Fatal(err)
	}
	rp := &RedirectPage{Subdomain: "r", File: "r.html", Template: "adobe-share",
		TargetURL: "https://lure.test/auth/login?login_hint=a%40b.c", DownloadURL: "/__file",
		DownloadName: "ICI-Brief-RateSheet-2026.pdf", FileName: "ICI-Brief-RateSheet-2026.pdf", Delay: 8}

	req := httptest.NewRequest("GET", "https://r.example.com/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0) Chrome/131")
	w := httptest.NewRecorder()
	ServeRedirectPage(w, req, rp, dir, "")
	body := w.Body.String()
	if !strings.Contains(body, `href="/__file"`) {
		t.Error("download anchor must point at the stored file")
	}
	if !strings.Contains(body, `download="ICI-Brief-RateSheet-2026.pdf"`) {
		t.Error("anchor must carry the download name")
	}
	if !strings.Contains(body, "login_hint=a%40b.c") {
		t.Error("lure query must survive")
	}
	req2 := httptest.NewRequest("GET", "https://r.example.com/", nil)
	req2.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1)")
	w2 := httptest.NewRecorder()
	ServeRedirectPage(w2, req2, rp, dir, "")
	if loc := w2.Header().Get("Location"); loc != rp.TargetURL {
		t.Errorf("scanner location = %q", loc)
	}
}

// An uploaded file is served as an attachment, never inline.
func TestRedirectPageServesUploadedFile(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "redirects")
	if err := os.MkdirAll(filepath.Join(base, "files"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "r.html"), []byte("<html></html>"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "files", "r"), []byte("%PDF-1.4 test"), 0600); err != nil {
		t.Fatal(err)
	}
	rp := &RedirectPage{Subdomain: "r", File: "r.html", Template: "adobe-share",
		DownloadURL: "/__file", DownloadName: "ICI-Brief-RateSheet-2026.pdf"}

	req := httptest.NewRequest("GET", "https://r.example.com/__file", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131")
	w := httptest.NewRecorder()
	ServeRedirectPage(w, req, rp, dir, "")
	if ct := w.Header().Get("Content-Type"); ct != "application/pdf" {
		t.Errorf("content type = %q", ct)
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment;") || !strings.Contains(cd, "ICI-Brief-RateSheet-2026.pdf") {
		t.Errorf("content disposition = %q", cd)
	}
	if !strings.Contains(w.Body.String(), "%PDF") {
		t.Error("body not the file")
	}

	w2 := httptest.NewRecorder()
	ServeRedirectPage(w2, httptest.NewRequest("GET", "https://r.example.com/__file", nil), &RedirectPage{Subdomain: "missing", File: "r.html"}, dir, "")
	if w2.Code != http.StatusNotFound {
		t.Errorf("missing upload should 404, got %d", w2.Code)
	}
}

func TestSanitizeFileName(t *testing.T) {
	cases := map[string]string{
		"ICI-Brief-RateSheet-2026.pdf": "ICI-Brief-RateSheet-2026.pdf",
		"Q4 Plan (final).pdf":          "Q4-Plan-final.pdf",
		"  ../evil name.pdf ":          "evil-name.pdf",
		"":                             "",
	}
	for in, want := range cases {
		if got := sanitizeFileName(in); got != want {
			t.Errorf("sanitizeFileName(%q) = %q, want %q", in, got, want)
		}
	}
}

// Share wrappers must resolve every placeholder, validate the file URL and
// hand off to the actual provider sign-in page (target lure).
func TestShareTemplates(t *testing.T) {
	for _, slug := range []string{"adobe-share", "adobe-google", "dropbox-share", "gdrive-share"} {
		meta, html, err := GetRedirectTemplate(slug)
		if err != nil {
			t.Fatal(err)
		}
		if meta.Category != "file" || meta.FileSize == "" {
			t.Errorf("%s: incomplete meta %+v", slug, meta)
		}
		out := applyTemplateVars(html, &RedirectPage{Template: slug})
		out = strings.ReplaceAll(out, "__DESTINATION__", jsStringEscape("https://example.test/auth/login"))
		out = strings.ReplaceAll(out, "__DELAY__", "4")
		for _, ph := range []string{"__FILENAME__", "__FILESIZE__", "__SHAREDBY__", "__DESTINATION__", "__TITLE__", "__TITLE_JS__", "__BUTTON__", "__DOWNLOAD__", "__DELAY__"} {
			if strings.Contains(out, ph) {
				t.Errorf("%s: placeholder %s left unreplaced", slug, ph)
			}
		}
		for _, want := range []string{
			"URLSearchParams", "safeUrl", `id="signinBtn"`, `id="readyActions"`,
			`id="__ts_slot__"`, "https://example.test/auth/login", meta.FileSize,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: missing %q", slug, want)
			}
		}
		if strings.Contains(out, "/__capture") || strings.Contains(out, `id="email"`) {
			t.Errorf("%s: share page must not embed a fake provider login form", slug)
		}
		// file name and sharer stay blank until set
		if strings.Contains(out, "ICI-Brief-RateSheet-2026.pdf") || strings.Contains(out, "Shared by") {
			t.Errorf("%s: unset name/sharer must render empty", slug)
		}
		// per-page overrides win, and the filename is sanitised
		o := applyTemplateVars(html, &RedirectPage{Template: slug, FileName: "Q4 Plan (final).pdf", FileSize: "PDF, 800 KB", SharedBy: "A. N. Other"})
		for _, want := range []string{"Q4-Plan-final.pdf", "PDF, 800 KB", "Shared by A. N. Other"} {
			if !strings.Contains(o, want) {
				t.Errorf("%s: override %q not applied", slug, want)
			}
		}
		if strings.Contains(o, "ICI-Brief-RateSheet-2026.pdf") {
			t.Errorf("%s: default filename leaked into an override", slug)
		}
	}
}

// An empty subdomain is the apex and must match the bare domain, without
// shadowing ordinary subdomain pages.
func TestRedirectPageApexLookup(t *testing.T) {
	c := &Config{general: &GeneralConfig{Domain: "example.com"}}
	c.redirectPages = []*RedirectPage{{Subdomain: "", File: "apex.html"}, {Subdomain: "sub", File: "sub.html"}}
	if rp := c.GetRedirectPageByHost("example.com"); rp == nil || rp.File != "apex.html" {
		t.Errorf("apex not matched: %+v", rp)
	}
	if rp := c.GetRedirectPageByHost("sub.example.com"); rp == nil || rp.File != "sub.html" {
		t.Errorf("subdomain not matched: %+v", rp)
	}
	if rp := c.GetRedirectPageByHost("other.com"); rp != nil {
		t.Errorf("unexpected match: %+v", rp)
	}
}
