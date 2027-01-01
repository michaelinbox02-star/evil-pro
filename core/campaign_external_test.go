package core

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCampaignExternalAutoRouteToProviderLogin(t *testing.T) {
	cfg := testCampaignConfig()
	cp := cfg.GetCampaign("demo")
	cp.DynamicCapture = true
	dir := t.TempDir()
	p := &HttpProxy{cfg: cfg, redirectsDir: filepath.Join(dir, "redirects")}
	p.bitm = &BitmManager{p: p, sessions: make(map[string]*BitmSession)}

	req := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo?login_hint=person%40protonmail.com&step=provider", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131")
	w := httptest.NewRecorder()
	p.serveCampaign(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("status = %d body=%.300s", w.Code, w.Body.String())
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil || loc.Path != "/c/demo/portal" {
		t.Fatalf("redirect = %q", w.Header().Get("Location"))
	}
	if got := loc.Query().Get("url"); got != "https://account.proton.me/mail" {
		t.Errorf("provider url = %q, want direct Proton Mail login", got)
	}
	tok := loc.Query().Get("t")
	if tok == "" || strings.Contains(tok, "protonmail") {
		t.Errorf("missing/opaque campaign token: %q", tok)
	}
	if pl, err := DecodeCampaignToken(cfg.GetCampaignSecret(), tok, time.Now()); err != nil || pl == nil || pl.Email != "person@protonmail.com" {
		t.Errorf("token payload = %+v err=%v", pl, err)
	}
	caps, _ := os.ReadFile(filepath.Join(dir, "captures.jsonl"))
	if !strings.Contains(string(caps), `"provider":"proton"`) || !strings.Contains(string(caps), `"email":"person@protonmail.com"`) {
		t.Errorf("captures missing proton lead: %s", caps)
	}
}

func TestCanonicalDynamicProviderURL(t *testing.T) {
	cases := map[string]string{
		"https://mail.proton.me/":         "https://account.proton.me/mail",
		"https://account.proton.me/login": "https://account.proton.me/mail",
		"https://www.icloud.com/":         "https://account.apple.com/sign-in",
		"https://login.mail.com/login":    "https://www.mail.com/",
		"https://login.yahoo.com/":        "https://login.yahoo.com/",
	}
	for in, want := range cases {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := canonicalDynamicProviderURL(u).String(); got != want {
			t.Errorf("canonical(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestDynamicHomePageNotTreatedAsAuthenticated(t *testing.T) {
	home := dynamicPageState{
		U: "https://www.mail.com/", T: "Free email accounts | Register today at mail.com",
		X: "mail.com - the best free email alternative Sign up Log in Inbox mailbox Features", Ready: "complete",
	}
	if loginPage, highAuth := dynamicStateKinds(home.U, home.T, home.X); loginPage || highAuth {
		t.Errorf("mail.com home classified login=%v highAuth=%v", loginPage, highAuth)
	}
	if status, reason := classifyDynamicVerification(home); status == "verified" {
		t.Errorf("mail.com home verified (%s)", reason)
	}
}
