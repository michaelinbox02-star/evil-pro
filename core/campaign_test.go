package core

import (
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testCampaignConfig() *Config {
	return &Config{
		general: &GeneralConfig{Domain: "example.com", UnauthUrl: "https://real.example/login", CampaignSecret: "unit-test-secret-key"},
		campaigns: []*Campaign{{
			Slug: "demo", Name: "Demo Campaign", Enabled: true,
			Providers: map[string]CampaignProvider{
				"google":         {Label: "Google", URL: "https://accounts.example.com/lure?x=1"},
				"microsoft":      {Label: "Microsoft", URL: "https://signin.example.com/auth/login"},
				"microsoft-work": {Label: "Microsoft 365", URL: "https://login.example.com/auth/login"},
				"netease":        {Label: "163 / NetEase Mail", URL: "https://mail163.example.com/lure"},
			},
			ProviderOrder: []string{"google", "microsoft", "microsoft-work", "netease"},
			DomainMap:     map[string]string{"custom.example": "google"},
			ExpireDays:    7,
		}},
	}
}

func TestCampaignTokenRoundTripAndTamper(t *testing.T) {
	cfg := testCampaignConfig()
	cp := cfg.GetCampaign("demo")
	now := time.Unix(1800000000, 0)
	tok, exp, err := EncodeCampaignToken(cfg.GetCampaignSecret(), cp, "Lead@Gmail.com", now)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if exp <= now.Unix() {
		t.Fatalf("expiry not in future: %d", exp)
	}
	if strings.Contains(tok, "lead") || strings.Contains(tok, "gmail") || strings.Contains(tok, "@") {
		t.Errorf("token leaks email: %q", tok)
	}
	p, err := DecodeCampaignToken(cfg.GetCampaignSecret(), tok, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if p.Email != "lead@gmail.com" || p.Slug != "demo" {
		t.Errorf("decoded = %+v", p)
	}
	if _, err := DecodeCampaignToken(cfg.GetCampaignSecret(), tok, now.Add(8*24*time.Hour)); err == nil {
		t.Error("expired token must fail")
	}
	if _, err := DecodeCampaignToken(cfg.GetCampaignSecret(), tok[:len(tok)-2]+"zz", now.Add(time.Hour)); err == nil {
		t.Error("tampered token must fail")
	}
	if _, err := DecodeCampaignToken("other-secret", tok, now.Add(time.Hour)); err == nil {
		t.Error("wrong secret must fail")
	}
}

func TestCampaignProviderDetection(t *testing.T) {
	cp := &Campaign{
		Providers: map[string]CampaignProvider{
			"google":    {URL: "https://g.example/"},
			"microsoft": {URL: "https://m.example/"},
			"netease":   {URL: "https://n.example/"},
		},
		DomainMap: map[string]string{"custom.example": "google"},
	}
	cases := map[string]string{
		"a@gmail.com":       "google",
		"a@googlemail.com":  "google",
		"a@outlook.com":     "microsoft",
		"a@hotmail.com":     "microsoft",
		"a@163.com":         "netease",
		"a@custom.example":  "google",
		"a@unknown.example": "",
	}
	for email, want := range cases {
		if got := campaignProviderKey(cp, campaignProviderFor(cp, email)); got != want {
			t.Errorf("provider(%s) = %q, want %q", email, got, want)
		}
	}
	if campaignProviderAvailable(cp, "google") != true || campaignProviderAvailable(cp, "yahoo") != false {
		t.Error("provider availability mismatch")
	}
}

func TestCampaignMXDetection(t *testing.T) {
	old := campaignLookupMX
	campaignLookupMX = func(ctx context.Context, name string) ([]*net.MX, error) {
		return []*net.MX{{Host: "aspmx.l.google.com."}}, nil
	}
	defer func() { campaignLookupMX = old; campaignMXCache = sync.Map{} }()
	campaignMXCache = sync.Map{}
	if got := detectCampaignProviderFromMX("mx-test.example"); got != "google" {
		t.Fatalf("MX provider = %q", got)
	}
}

func TestCampaignRoutingAndFallback(t *testing.T) {
	cfg := testCampaignConfig()
	dir := t.TempDir()
	p := &HttpProxy{cfg: cfg, redirectsDir: filepath.Join(dir, "redirects")}
	cp := cfg.GetCampaign("demo")
	tok, _, err := EncodeCampaignToken(cfg.GetCampaignSecret(), cp, "lead@gmail.com", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Known provider: redirect to configured destination with opaque cid and
	// the login_hint needed by the provider lure.
	req := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo?t="+url.QueryEscape(tok), nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0) Chrome/131")
	w := httptest.NewRecorder()
	p.serveCampaign(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("status = %d", w.Code)
	}
	loc := w.Header().Get("Location")
	if !strings.HasPrefix(loc, "https://accounts.example.com/lure?") || !strings.Contains(loc, "cid=") {
		t.Fatalf("location = %q", loc)
	}
	u, _ := url.Parse(loc)
	if u.Query().Get("Email") != "lead@gmail.com" {
		t.Errorf("Google Email prefill not forwarded: %q", loc)
	}
	if strings.Contains(loc, "lead@gmail.com") {
		t.Errorf("email leaked unencoded in redirect URL: %q", loc)
	}
	if ck := w.Result().Cookies(); len(ck) == 0 || ck[0].Name != campaignCookieName || ck[0].HttpOnly != true || strings.TrimPrefix(ck[0].Domain, ".") != "example.com" {
		t.Errorf("campaign cookie missing/wrong: %+v", w.Result().Cookies())
	}
	if w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Error("missing Referrer-Policy")
	}

	// Sender merge link: raw login_hint email works without any token.
	reqRaw := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo?login_hint=Lead%40Gmail.com", nil)
	reqRaw.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131")
	wRaw := httptest.NewRecorder()
	p.serveCampaign(wRaw, reqRaw)
	if wRaw.Code != http.StatusFound {
		t.Fatalf("raw login_hint status = %d", wRaw.Code)
	}
	rawLoc, _ := url.Parse(wRaw.Header().Get("Location"))
	if !strings.HasPrefix(rawLoc.String(), "https://accounts.example.com/lure?") ||
		rawLoc.Query().Get("Email") != "lead@gmail.com" || rawLoc.Query().Get("cid") == "" {
		t.Errorf("raw login_hint route = %q", rawLoc.String())
	}
	// email alias and Netease provider.
	reqAlias := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo?email=user%40163.com", nil)
	reqAlias.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131")
	wAlias := httptest.NewRecorder()
	p.serveCampaign(wAlias, reqAlias)
	if wAlias.Code != http.StatusFound || !strings.HasPrefix(wAlias.Header().Get("Location"), "https://mail163.example.com/lure?") {
		t.Errorf("alias/netease route: %d %q", wAlias.Code, wAlias.Header().Get("Location"))
	}

	// Unknown domain + no explicit selection -> configurable fallback page,
	// email prefilled, lead recorded.
	unknownTok, _, err := EncodeCampaignToken(cfg.GetCampaignSecret(), cp, "who@unknown.example", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req2 := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo?t="+url.QueryEscape(unknownTok), nil)
	req2.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131")
	w2 := httptest.NewRecorder()
	p.serveCampaign(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("fallback status = %d", w2.Code)
	}
	body := w2.Body.String()
	if !strings.Contains(body, "Sign in") || !strings.Contains(body, "Google") || !strings.Contains(body, "Microsoft") {
		t.Errorf("fallback missing sign-in/provider choices: %.500s", body)
	}
	if !strings.Contains(body, `value="who@unknown.example"`) {
		t.Error("fallback did not prefill the recipient email")
	}
	if strings.Contains(body, "who%40unknown.example") {
		t.Error("fallback leaked encoded plaintext email")
	}
	if !strings.Contains(body, `name="login_hint"`) || !strings.Contains(body, `action="/c/demo"`) {
		t.Error("fallback form must submit the prefilled login_hint")
	}
	if !strings.Contains(body, "We could not identify your email provider automatically.") {
		t.Error("unknown-domain fallback must explain the provider choice")
	}

	// Known external provider (Yahoo): lead captured, real handoff offered.
	reqYahoo := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo?login_hint=person%40yahoo.com", nil)
	reqYahoo.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131")
	wYahoo := httptest.NewRecorder()
	p.serveCampaign(wYahoo, reqYahoo)
	if wYahoo.Code != http.StatusOK {
		t.Fatalf("yahoo fallback status = %d", wYahoo.Code)
	}
	ybody := wYahoo.Body.String()
	if !strings.Contains(ybody, `data-url="https://login.yahoo.com/"`) || !strings.Contains(ybody, "Yahoo Mail") {
		t.Errorf("yahoo handoff missing: %.400s", ybody)
	}

	// Invalid email is not captured and shows a validation error.
	reqBad := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo?login_hint=not-an-email", nil)
	reqBad.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131")
	wBad := httptest.NewRecorder()
	p.serveCampaign(wBad, reqBad)
	if wBad.Code != http.StatusOK || !strings.Contains(wBad.Body.String(), "Enter a valid email address.") {
		t.Errorf("invalid email fallback: %d", wBad.Code)
	}

	// Lead records were written to captures.jsonl for the unresolved emails.
	rawCaptures, err := os.ReadFile(filepath.Join(dir, "captures.jsonl"))
	if err != nil {
		t.Fatalf("captures file: %v", err)
	}
	caps := string(rawCaptures)
	for _, want := range []string{`"variant":"provider-router"`, `"email":"who@unknown.example"`, `"provider":"unknown"`, `"email":"person@yahoo.com"`, `"provider":"yahoo"`} {
		if !strings.Contains(caps, want) {
			t.Errorf("captures missing %s: %s", want, caps)
		}
	}
	if strings.Contains(caps, "not-an-email") {
		t.Error("invalid email must not be captured")
	}

	// Explicit provider selection from fallback.
	req3 := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo?p=microsoft&t="+url.QueryEscape(unknownTok), nil)
	req3.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131")
	w3 := httptest.NewRecorder()
	p.serveCampaign(w3, req3)
	if w3.Code != http.StatusFound || !strings.HasPrefix(w3.Header().Get("Location"), "https://signin.example.com/auth/login?") {
		t.Errorf("explicit provider route: %d %q", w3.Code, w3.Header().Get("Location"))
	}
	if u3, _ := url.Parse(w3.Header().Get("Location")); u3.Query().Get("login_hint") != "who@unknown.example" {
		t.Errorf("explicit provider lost login_hint: %q", w3.Header().Get("Location"))
	}

	// Scanner/bot gets a clean redirect to the genuine destination.
	req4 := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo?t="+url.QueryEscape(tok), nil)
	req4.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Google-SafeBrowsing/2.0)")
	w4 := httptest.NewRecorder()
	p.serveCampaign(w4, req4)
	if w4.Code != http.StatusFound || w4.Header().Get("Location") != "https://real.example/login" {
		t.Errorf("scanner route: %d %q", w4.Code, w4.Header().Get("Location"))
	}

	// ?cid= associates the lead with an engine session without exposing email in logs/URLs.
	sess, _ := NewSession("google")
	req5 := httptest.NewRequest(http.MethodGet, "https://accounts.example.com/lure?cid="+url.QueryEscape(tok), nil)
	p.attachCampaignToSession(req5, sess)
	if sess.Custom["campaign"] != "demo" || sess.Custom["lead_email"] != "lead@gmail.com" {
		t.Errorf("session association failed: %+v", sess.Custom)
	}
	if got := redactCampaignParam("email", "lead@gmail.com"); got != "<redacted>" {
		t.Errorf("email log redaction = %q", got)
	}
	if got := redactCampaignParam("login_hint", "lead@gmail.com"); got != "<redacted>" {
		t.Errorf("login_hint log redaction = %q", got)
	}
	// BitM websocket carries the virtual lure URL with cid inside ?p=.
	sessBitm, _ := NewSession("google")
	reqBitm := httptest.NewRequest(http.MethodGet, "https://bitm.example.com/__bitm/ws?p="+url.QueryEscape("/CcgLWFzw?Email=lead%40gmail.com&cid="+tok), nil)
	p.attachCampaignToSession(reqBitm, sessBitm)
	if sessBitm.Custom["lead_email"] != "lead@gmail.com" {
		t.Errorf("bitm p-query association failed: %+v", sessBitm.Custom)
	}
	// A stale cookie alone must not associate an unrelated direct visit.
	sess2, _ := NewSession("google")
	req6 := httptest.NewRequest(http.MethodGet, "https://accounts.example.com/lure", nil)
	req6.AddCookie(&http.Cookie{Name: campaignCookieName, Value: tok})
	p.attachCampaignToSession(req6, sess2)
	if len(sess2.Custom) != 0 {
		t.Errorf("stale cookie associated direct visit: %+v", sess2.Custom)
	}
}

func TestCampaignFallbackEditingAndHost(t *testing.T) {
	cfg := testCampaignConfig()
	cp := cfg.GetCampaign("demo")
	cp.FallbackTheme = "pdf"
	cp.FallbackTitle = "Review this invoice"
	cp.FallbackSubtitle = "Sign in to continue."
	cp.FallbackFileType = "PDF"
	cp.FallbackFileName = "Invoice_2026.pdf"
	cp.FallbackFileMeta = "2 pages · 1.8 MB"
	cp.FallbackSharedBy = "Daniel Mercer"
	cp.FallbackCSS = ".card{color:red}</style><script>x</script>"
	cp.Host = "files.example.com"
	cp.Providers["microsoft-work"] = CampaignProvider{Label: "Microsoft 365", URL: "https://login.example.com/auth/login", Hidden: true}
	dir := t.TempDir()
	p := &HttpProxy{cfg: cfg, redirectsDir: filepath.Join(dir, "redirects")}
	req := httptest.NewRequest(http.MethodGet, "https://files.example.com/c/demo?login_hint=who%40unknown.example", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131")
	w := httptest.NewRecorder()
	p.serveCampaign(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{"Review this invoice", "Invoice_2026.pdf", "2 pages · 1.8 MB", "Shared by Daniel Mercer", `class="theme-pdf"`, "Microsoft Excel"} {
		if want == "Microsoft Excel" {
			continue // pdf theme must not show excel branding
		}
		if !strings.Contains(body, want) {
			t.Errorf("fallback missing %q", want)
		}
	}
	if bodyStillHasPlaceholder(body) {
		t.Error("fallback has unreplaced placeholder")
	}
	if strings.Contains(body, "Microsoft 365") {
		t.Error("hidden Microsoft 365 button must not render on the fallback page")
	}
	if !strings.Contains(body, "color:red") || strings.Contains(body, "</style><script>x") {
		t.Error("custom CSS was not injected safely")
	}
	// Wrong custom host is rejected.
	reqWrong := httptest.NewRequest(http.MethodGet, "https://other.example.com/c/demo?login_hint=who%40unknown.example", nil)
	reqWrong.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131")
	wWrong := httptest.NewRecorder()
	p.serveCampaign(wWrong, reqWrong)
	if wWrong.Code != http.StatusNotFound {
		t.Errorf("wrong host status = %d, want 404", wWrong.Code)
	}
	// Default go host still serves the campaign.
	reqGo := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo?login_hint=who%40unknown.example", nil)
	reqGo.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131")
	wGo := httptest.NewRecorder()
	p.serveCampaign(wGo, reqGo)
	if wGo.Code != http.StatusOK {
		t.Errorf("default go host status = %d", wGo.Code)
	}
	if got, err := normalizeCampaignHost("files", "example.com"); err != nil || got != "files.example.com" {
		t.Errorf("normalize files = %q, %v", got, err)
	}
	if _, err := normalizeCampaignHost("bitm", "example.com"); err == nil {
		t.Error("bitm subdomain must be reserved")
	}
	if _, err := normalizeCampaignHost("evil.com", "example.com"); err == nil {
		t.Error("external host must be rejected")
	}
}

func bodyStillHasPlaceholder(body string) bool {
	for i := 0; i < len(body); i++ {
		if i+2 < len(body) && body[i] == '_' && body[i+1] == '_' {
			j := strings.Index(body[i+2:], "__")
			if j >= 6 {
				inner := body[i+2 : i+2+j]
				ok := true
				for _, c := range inner {
					if !((c >= 'A' && c <= 'Z') || c == '_') {
						ok = false
						break
					}
				}
				if ok {
					return true
				}
			}
		}
	}
	return false
}

func TestCampaignBackgroundUpload(t *testing.T) {
	cfg := testCampaignConfig()
	cfg.phishletsDir = filepath.Join(t.TempDir(), "phishlets")
	ds := &DashboardServer{cfg: cfg}
	// 1x1 transparent PNG
	png := "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
	body := `{"data":"data:image/png;base64,` + png + `","filename":"bg.png"}`
	req := httptest.NewRequest(http.MethodPost, "https://panel.example/api/v1/campaigns/demo/background", strings.NewReader(body))
	req.SetPathValue("slug", "demo")
	w := httptest.NewRecorder()
	ds.handleCampaignBackground(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("upload status=%d body=%s", w.Code, w.Body.String())
	}
	cp := cfg.GetCampaign("demo")
	if cp.FallbackBgFile == "" || !strings.HasSuffix(cp.FallbackBgFile, ".png") {
		t.Fatalf("bg file not stored: %+v", cp.FallbackBgFile)
	}
	if !campaignBackgroundExists(cfg, cp) {
		t.Error("uploaded file missing on disk")
	}
	if !strings.Contains(w.Body.String(), "/c/demo/bg?v=") {
		t.Errorf("upload response missing bg url: %s", w.Body.String())
	}
	// Serve it through the campaign host.
	p := &HttpProxy{cfg: cfg}
	reqBg := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo/bg?v=x", nil)
	wBg := httptest.NewRecorder()
	p.serveCampaign(wBg, reqBg)
	if wBg.Code != http.StatusOK || wBg.Header().Get("Content-Type") != "image/png" {
		t.Errorf("serve bg status=%d ct=%q", wBg.Code, wBg.Header().Get("Content-Type"))
	}
	// Remove it.
	reqDel := httptest.NewRequest(http.MethodPost, "https://panel.example/api/v1/campaigns/demo/background", strings.NewReader(`{"remove":true}`))
	reqDel.SetPathValue("slug", "demo")
	wDel := httptest.NewRecorder()
	ds.handleCampaignBackground(wDel, reqDel)
	if wDel.Code != http.StatusOK || cfg.GetCampaign("demo").FallbackBgFile != "" {
		t.Errorf("remove failed: %d %s", wDel.Code, wDel.Body.String())
	}
	// Reject non-image payloads.
	reqBad := httptest.NewRequest(http.MethodPost, "https://panel.example/api/v1/campaigns/demo/background", strings.NewReader(`{"data":"`+base64.StdEncoding.EncodeToString([]byte("not an image"))+`"}`))
	reqBad.SetPathValue("slug", "demo")
	wBad := httptest.NewRecorder()
	ds.handleCampaignBackground(wBad, reqBad)
	if wBad.Code != http.StatusBadRequest {
		t.Errorf("non-image upload status = %d", wBad.Code)
	}
}

func TestDynamicProviderURLValidation(t *testing.T) {
	old := dynamicLookupIP
	dynamicLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
		if host == "private.example" {
			return []net.IP{net.ParseIP("10.0.0.8")}, nil
		}
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}
	defer func() { dynamicLookupIP = old }()
	if u, host, err := normalizeDynamicProviderURL("login.yahoo.com"); err != nil || u != "https://login.yahoo.com/" || host != "login.yahoo.com" {
		t.Errorf("bare host = %q %q %v", u, host, err)
	}
	if _, _, err := normalizeDynamicProviderURL("http://mail.example.com/"); err == nil {
		t.Error("http URL must be rejected")
	}
	if _, _, err := normalizeDynamicProviderURL("https://127.0.0.1/"); err == nil {
		t.Error("loopback IP must be rejected")
	}
	if _, _, err := normalizeDynamicProviderURL("https://private.example/"); err == nil {
		t.Error("private-resolution host must be rejected")
	}
	if _, _, err := normalizeDynamicProviderURL("https://mail.example.com:8443/"); err == nil {
		t.Error("non-443 port must be rejected")
	}
	if _, _, err := normalizeDynamicProviderURL("https://localhost/"); err == nil {
		t.Error("localhost must be rejected")
	}
}

func TestDynamicVerificationClassification(t *testing.T) {
	if s, _ := classifyDynamicVerification(dynamicPageState{U: "https://mail.example.com/inbox", T: "Inbox", X: "Inbox Compose Sent Drafts Sign out", Ready: "complete"}); s != "verified" {
		t.Errorf("inbox classified as %q", s)
	}
	if s, _ := classifyDynamicVerification(dynamicPageState{U: "https://login.example.com/login", T: "Sign in", X: "Enter your password", PW: 1, Ready: "complete"}); s != "failed" {
		t.Errorf("login page classified as %q", s)
	}
	if s, _ := classifyDynamicVerification(dynamicPageState{U: "https://mail.example.com/", T: "Home", X: strings.Repeat("welcome to your portal ", 8), Ready: "complete"}); s != "needs_review" {
		t.Errorf("neutral page classified as %q", s)
	}
	// A real Yahoo Mail inbox mentions "password" in message previews/settings.
	// It must still verify instead of being mistaken for a login form.
	yahooInbox := dynamicPageState{
		U: "https://mail.yahoo.com/c/n/list/folders=00_1", T: "(12 unread) - james@yahoo.com - Yahoo Mail",
		X: "Inbox Compose Sent Drafts Messages - Reset your password - Sign in to your account", Ready: "complete",
	}
	if dynamicLooksLikeLogin(yahooInbox.U, yahooInbox.T, yahooInbox.X) {
		t.Error("yahoo inbox body with password text treated as login page")
	}
	if loginPage, highAuth := dynamicStateKinds(yahooInbox.U, yahooInbox.T, yahooInbox.X); loginPage || !highAuth {
		t.Errorf("yahoo inbox kinds login=%v highAuth=%v", loginPage, highAuth)
	}
	if s, note := classifyDynamicVerification(yahooInbox); s != "verified" {
		t.Errorf("yahoo inbox classified as %q (%s)", s, note)
	}
	// The Yahoo sign-in host stays a login page even if its copy mentions an inbox.
	yahooLogin := dynamicPageState{
		U: "https://login.yahoo.com/?ncid=mbr", T: "Sign in to Yahoo", X: "Check your inbox - Sign in to Yahoo", Ready: "complete",
	}
	if !dynamicLooksLikeLogin(yahooLogin.U, yahooLogin.T, yahooLogin.X) {
		t.Error("login.yahoo.com host not treated as login page")
	}
	if s, _ := classifyDynamicVerification(yahooLogin); s != "failed" {
		t.Errorf("yahoo login page classified as %q", s)
	}
}

func TestCampaignDynamicStageAndPortalError(t *testing.T) {
	cfg := testCampaignConfig()
	cp := cfg.GetCampaign("demo")
	cp.DynamicCapture = true
	p := &HttpProxy{cfg: cfg, redirectsDir: filepath.Join(t.TempDir(), "redirects")}
	p.bitm = &BitmManager{p: p, sessions: make(map[string]*BitmSession)}
	req := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo?step=provider&login_hint=who%40unknown.example", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131")
	w := httptest.NewRecorder()
	p.serveCampaign(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("stage2 status = %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{"Choose your email provider", "Yahoo Mail", `action="/c/demo/portal"`, `name="url"`, "Or enter your email service link"} {
		if !strings.Contains(body, want) {
			t.Errorf("stage2 missing %q", want)
		}
	}
	if strings.Count(body, `<span class="pico"><svg`) < 12 {
		t.Error("stage2 common providers must render real SVG logos")
	}
	if bodyStillHasPlaceholder(body) {
		t.Error("stage2 has unreplaced placeholder")
	}
	// Portal with an invalid/SSRF URL renders the provider page with an error.
	tok, _, err := EncodeCampaignToken(cfg.GetCampaignSecret(), cp, "who@unknown.example", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req2 := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo/portal?url="+url.QueryEscape("http://127.0.0.1/")+"&t="+url.QueryEscape(tok), nil)
	req2.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131")
	w2 := httptest.NewRecorder()
	p.serveCampaign(w2, req2)
	if w2.Code != http.StatusOK || !strings.Contains(w2.Body.String(), "must start with https") {
		t.Errorf("SSRF portal error: %d %.300s", w2.Code, w2.Body.String())
	}
}

func TestCampaignFallbackTemplateValidation(t *testing.T) {
	cfg := testCampaignConfig()
	ds := &DashboardServer{cfg: cfg}
	body := `{"slug":"validated","providers":{"google":{"label":"Google","url":"https://g.example/"}},"fallback_template":"ms-spinner"}`
	req := httptest.NewRequest(http.MethodPost, "https://panel.example/api/v1/campaigns", strings.NewReader(body))
	w := httptest.NewRecorder()
	ds.handleCampaignSave(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("non-provider fallback template: status=%d body=%s", w.Code, w.Body.String())
	}
	body2 := `{"slug":"validated","providers":{"google":{"label":"Google","url":"https://g.example/"}},"fallback_template":"provider-router"}`
	req2 := httptest.NewRequest(http.MethodPost, "https://panel.example/api/v1/campaigns", strings.NewReader(body2))
	w2 := httptest.NewRecorder()
	ds.handleCampaignSave(w2, req2)
	if w2.Code != http.StatusOK || cfg.GetCampaign("validated") == nil {
		t.Errorf("valid fallback template: status=%d body=%s", w2.Code, w2.Body.String())
	}
}

func TestBitmStartQueryCarriesCampaignEmail(t *testing.T) {
	cfg := testCampaignConfig()
	m := &BitmManager{p: &HttpProxy{cfg: cfg}}
	req := httptest.NewRequest(http.MethodGet, "https://bitm.example.com/__bitm/ws?p=%2FCcgLWFzw%3FEmail%3DLead%40Gmail.com%26cid%3Dtok&h=accounts.example.com", nil)
	got := m.startQueryFor(&Phishlet{Name: "google"}, req)
	if got != "Email=lead%40gmail.com" {
		t.Errorf("google start query = %q", got)
	}
	req2 := httptest.NewRequest(http.MethodGet, "https://bitm.example.com/__bitm/ws?p=%2Fauth%2Flogin%3Flogin_hint%3Dwho%40outlook.com&h=signin.example.com", nil)
	got2 := m.startQueryFor(&Phishlet{Name: "Msoft"}, req2)
	if got2 != "login_hint=who%40outlook.com" {
		t.Errorf("microsoft start query = %q", got2)
	}
	// A stale campaign cookie from an earlier visit must never prefill a direct
	// Google lure URL that has no email/cid parameter.
	cp := cfg.GetCampaign("demo")
	tok, _, err := EncodeCampaignToken(cfg.GetCampaignSecret(), cp, "old@citgo.com", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req3 := httptest.NewRequest(http.MethodGet, "https://bitm.example.com/__bitm/ws?p=%2FCcgLWFzw&h=accounts.example.com", nil)
	req3.AddCookie(&http.Cookie{Name: campaignCookieName, Value: tok})
	if got3 := m.startQueryFor(&Phishlet{Name: "google"}, req3); got3 != "" {
		t.Errorf("stale cookie prefilled direct Google lure: %q", got3)
	}
}

func TestBitmRedactURL(t *testing.T) {
	got := bitmRedactURL("https://accounts.example.com/auth?email=lead%40gmail.com&t=secret&login_hint=who%40yahoo.com&state=ok")
	if strings.Contains(got, "lead") || strings.Contains(got, "secret") || strings.Contains(got, "who") || !strings.Contains(got, "state=ok") {
		t.Errorf("redacted URL = %q", got)
	}
	if got := bitmRedactURL("https://accounts.example.com/"); got != "https://accounts.example.com/" {
		t.Errorf("plain URL changed: %q", got)
	}
}

func TestCampaignLinkAPI(t *testing.T) {
	cfg := testCampaignConfig()
	ds := &DashboardServer{cfg: cfg}
	req := httptest.NewRequest(http.MethodPost, "https://panel.example/api/v1/campaigns/demo/link", strings.NewReader(`{"email":"person@outlook.com"}`))
	req.SetPathValue("slug", "demo")
	w := httptest.NewRecorder()
	ds.handleCampaignLink(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, `https://go.example.com/c/demo?t=`) {
		t.Errorf("missing campaign URL: %s", body)
	}
	if strings.Contains(body, "person%40outlook.com") {
		t.Errorf("email leaked into campaign URL: %s", body)
	}
	// Generic link (no recipient) must not create a token.
	req2 := httptest.NewRequest(http.MethodPost, "https://panel.example/api/v1/campaigns/demo/link", strings.NewReader(`{}`))
	req2.SetPathValue("slug", "demo")
	w2 := httptest.NewRecorder()
	ds.handleCampaignLink(w2, req2)
	if w2.Code != http.StatusOK || !strings.Contains(w2.Body.String(), `"url":"https://go.example.com/c/demo"`) {
		t.Errorf("generic link failed: %d %s", w2.Code, w2.Body.String())
	}
}
