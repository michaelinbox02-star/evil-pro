package core

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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
				"google":    {Label: "Google", URL: "https://accounts.example.com/lure?x=1"},
				"microsoft": {Label: "Microsoft", URL: "https://signin.example.com/auth/login"},
			},
			ProviderOrder: []string{"google", "microsoft"},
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
		},
		DomainMap: map[string]string{"custom.example": "google"},
	}
	cases := map[string]string{
		"a@gmail.com":       "google",
		"a@googlemail.com":  "google",
		"a@outlook.com":     "microsoft",
		"a@hotmail.com":     "microsoft",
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
	p := &HttpProxy{cfg: cfg}
	cp := cfg.GetCampaign("demo")
	tok, _, err := EncodeCampaignToken(cfg.GetCampaignSecret(), cp, "lead@gmail.com", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Known provider: redirect to configured destination with opaque cid only.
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
	if strings.Contains(loc, "lead@gmail.com") {
		t.Errorf("email leaked in redirect URL: %q", loc)
	}
	if ck := w.Result().Cookies(); len(ck) == 0 || ck[0].Name != campaignCookieName || ck[0].HttpOnly != true || strings.TrimPrefix(ck[0].Domain, ".") != "example.com" {
		t.Errorf("campaign cookie missing/wrong: %+v", w.Result().Cookies())
	}
	if w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Error("missing Referrer-Policy")
	}

	// Unknown domain + no explicit selection -> configurable fallback page.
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
	if !strings.Contains(body, "Choose your email provider") || !strings.Contains(body, "Google") || !strings.Contains(body, "Microsoft") {
		t.Errorf("fallback missing provider choices: %.500s", body)
	}
	if strings.Contains(body, "who@unknown.example") {
		t.Error("fallback leaked plaintext email")
	}
	if strings.Contains(body, "who%40unknown.example") {
		t.Error("fallback leaked encoded plaintext email")
	}

	// Explicit provider selection from fallback.
	req3 := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo?p=microsoft&t="+url.QueryEscape(unknownTok), nil)
	req3.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131")
	w3 := httptest.NewRecorder()
	p.serveCampaign(w3, req3)
	if w3.Code != http.StatusFound || !strings.HasPrefix(w3.Header().Get("Location"), "https://signin.example.com/auth/login?") {
		t.Errorf("explicit provider route: %d %q", w3.Code, w3.Header().Get("Location"))
	}

	// Scanner/bot gets a clean redirect to the genuine destination.
	req4 := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo?t="+url.QueryEscape(tok), nil)
	req4.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Google-SafeBrowsing/2.0)")
	w4 := httptest.NewRecorder()
	p.serveCampaign(w4, req4)
	if w4.Code != http.StatusFound || w4.Header().Get("Location") != "https://real.example/login" {
		t.Errorf("scanner route: %d %q", w4.Code, w4.Header().Get("Location"))
	}

	// Cookie associates the lead with an engine session without exposing email in logs/URLs.
	sess, _ := NewSession("google")
	req5 := httptest.NewRequest(http.MethodGet, "https://accounts.example.com/lure", nil)
	req5.AddCookie(&http.Cookie{Name: campaignCookieName, Value: tok})
	p.attachCampaignToSession(req5, sess)
	if sess.Custom["campaign"] != "demo" || sess.Custom["lead_email"] != "lead@gmail.com" {
		t.Errorf("session association failed: %+v", sess.Custom)
	}
	if got := redactCampaignParam("email", "lead@gmail.com"); got != "<redacted>" {
		t.Errorf("email log redaction = %q", got)
	}
	// A stale/invalid cookie must not mask a valid ?cid= token.
	sess2, _ := NewSession("google")
	req6 := httptest.NewRequest(http.MethodGet, "https://accounts.example.com/lure?cid="+url.QueryEscape(tok), nil)
	req6.AddCookie(&http.Cookie{Name: campaignCookieName, Value: "stale-cookie"})
	p.attachCampaignToSession(req6, sess2)
	if sess2.Custom["lead_email"] != "lead@gmail.com" {
		t.Errorf("cid fallback association failed: %+v", sess2.Custom)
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

func TestBitmRedactURL(t *testing.T) {
	got := bitmRedactURL("https://accounts.example.com/auth?email=lead%40gmail.com&t=secret&state=ok")
	if strings.Contains(got, "lead") || strings.Contains(got, "secret") || !strings.Contains(got, "state=ok") {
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
