package core

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The provider profile must come from the phishlet file, not from code, so a
// Microsoft flow can be described without touching the engine.
func loadBitmProfile(t *testing.T, path string) *Phishlet {
	t.Helper()
	pl, err := NewPhishlet("Msoft", path, nil, &Config{})
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return pl
}

func TestMchinaBitmProfile(t *testing.T) {
	p := loadBitmProfile(t, filepath.Join("..", "phishlets", "Mchina.yaml"))

	if got := p.BitmSelectors("user"); len(got) == 0 || got[0] != "input[type=text]" {
		t.Fatalf("user selector not taken from the phishlet: %v", got)
	}
	if got := p.BitmSelectors("pass"); len(got) == 0 || got[0] != "input[type=password]" {
		t.Fatalf("pass selector not taken from the phishlet: %v", got)
	}
	if p.login.domain != "login.made-in-china.com" {
		t.Fatalf("login domain wrong: %q", p.login.domain)
	}
	if b := (&BitmSession{pl: p}); b.startURL() != "https://login.made-in-china.com/" {
		t.Fatalf("start url wrong: %q", b.startURL())
	}
	// The pair is required (ANDed) by the auth_tokens section, so both names must
	// count and a bystander cookie must not.
	if !(&BitmSession{pl: p}).isAuthCookie("lg") || !(&BitmSession{pl: p}).isAuthCookie("LVT") {
		t.Fatal("declared auth cookies must count")
	}
	if (&BitmSession{pl: p}).isAuthCookie("lang") {
		t.Fatal("lang must not confirm a login")
	}
	if len(p.bitmCookieURLs) == 0 || p.bitmDoneURL == "" {
		t.Fatal("cookie urls and done url must be set")
	}
	// the Google sign-in path hands the session to a host that is not a phish
	// host, so its cookies must be allowed explicitly
	b := &BitmSession{pl: p}
	if !b.cookieDomainOK(".accounts.google.com") {
		t.Fatal("google cookies must be allowed by bitm_cookie_domains")
	}
	if b.cookieDomainOK(".doubleclick.net") {
		t.Fatal("unrelated cookies must still be filtered")
	}
}

func TestMicrosoftBitmProfile(t *testing.T) {
	p := loadBitmProfile(t, filepath.Join("..", "phishlets", "Msoft.yaml"))

	if got := p.BitmSelectors("user"); len(got) == 0 || got[0] != "#i0116" {
		t.Fatalf("user selector not taken from the phishlet: %v", got)
	}
	if got := p.BitmSelectors("otp"); len(got) == 0 || got[0] != "#idTxtBx_SAOTCC_OTC" {
		t.Fatalf("otp selector not taken from the phishlet: %v", got)
	}
	if len(p.bitmAuthCookies) == 0 {
		t.Fatal("auth cookie names missing")
	}
	if p.bitmDoneURL == "" {
		t.Fatal("done url missing")
	}
	if p.login.domain != "login.microsoftonline.com" {
		t.Fatalf("login domain must be the origin host, got %q", p.login.domain)
	}
	if b := (&BitmSession{pl: p}); b.startURL() != "https://login.microsoftonline.com/" {
		t.Fatalf("start url wrong: %q", b.startURL())
	}
	for _, u := range p.bitmCookieURLs {
		if regexp.MustCompile(`^https://`).FindString(u) == "" {
			t.Fatalf("cookie url is not absolute https: %q", u)
		}
	}
	if len(p.bitmAuto) != 4 {
		t.Fatalf("expected 4 friction rules, got %d", len(p.bitmAuto))
	}
	for _, r := range p.bitmAuto {
		if r.Click == nil {
			t.Fatal("auto rule click regex missing")
		}
		pat := bitmClickPattern(r.Click.String())
		if strings.HasPrefix(pat, "(?") {
			t.Errorf("auto click pattern still carries Go inline flags: %q", pat)
		}
	}
}

func TestBitmAutoClickPattern(t *testing.T) {
	re := regexp.MustCompile(`(?i)^(not now|next)$`)
	if got := bitmClickPattern(re.String()); got != "^(not now|next)$" {
		t.Fatalf("bitmClickPattern = %q", got)
	}
}

func TestBitmSelectorDefaults(t *testing.T) {
	p := &Phishlet{}
	if got := p.BitmSelectors("user"); len(got) == 0 || got[0] != "#identifierId" {
		t.Fatalf("google user default changed: %v", got)
	}
	if got := p.BitmSelectors("next"); len(got) == 0 || got[0] != "#identifierNext" {
		t.Fatalf("google next default changed: %v", got)
	} else {
		hasTotpNext := false
		for _, s := range got {
			if s == "#totpNext" {
				hasTotpNext = true
			}
		}
		if !hasTotpNext {
			t.Errorf("next defaults miss Google OTP button: %v", got)
		}
	}
	if got := p.BitmSelectors("otp"); len(got) == 0 || got[0] != "input[name=otp]" {
		t.Fatalf("otp default changed: %v", got)
	} else {
		hasTotp := false
		for _, s := range got {
			if s == "#totpPin" || s == "input[name=totpPin]" {
				hasTotp = true
			}
		}
		if !hasTotp {
			t.Errorf("otp defaults miss Google totpPin field: %v", got)
		}
	}
}

func TestBitmAuthCookieDetection(t *testing.T) {
	g := &BitmSession{}
	if !g.isAuthCookie("__Secure-1PSID") || !g.isAuthCookie("SID") {
		t.Fatal("google auth cookie names must still count")
	}
	if g.isAuthCookie("NID") {
		t.Fatal("a non-auth cookie must not confirm a login")
	}
	ms := &BitmSession{pl: &Phishlet{bitmAuthCookies: []string{"ESTSAUTH", "ESTSAUTHPERSISTENT"}}}
	if !ms.isAuthCookie("estsauth") {
		t.Fatal("declared auth cookie must match case-insensitively")
	}
	if ms.isAuthCookie("__Secure-1PSID") {
		t.Fatal("a declared list must win over the google defaults")
	}
}

func TestBitmCookieDomainFilter(t *testing.T) {
	b := &BitmSession{pl: &Phishlet{domains: []string{"microsoftonline.com", "live.com"}}}
	for _, d := range []string{".login.microsoftonline.com", "login.microsoftonline.com", ".live.com"} {
		if !b.cookieDomainOK(d) {
			t.Errorf("%s should be captured", d)
		}
	}
	for _, d := range []string{".doubleclick.net", ".google.com"} {
		if b.cookieDomainOK(d) {
			t.Errorf("%s should be filtered out", d)
		}
	}
	// no phishlet: keep everything
	if !(&BitmSession{}).cookieDomainOK(".anything.test") {
		t.Error("without a phishlet the filter must not drop cookies")
	}
}

func TestBitmAutoRules(t *testing.T) {
	rules := []BitmAuto{
		{Text: regexp.MustCompile(`(?i)stay signed in`), Click: regexp.MustCompile(`(?i)^yes$`)},
		{URL: regexp.MustCompile(`/common/SAS/`), Click: regexp.MustCompile(`(?i)^not now$`)},
	}
	stay := "Stay signed in?\nDo this to reduce the number of times you are asked to sign in."
	if !bitmAutoMatch(rules[0], "https://x/common/login", stay) {
		t.Fatal("stay-signed-in rule should match its page")
	}
	if bitmAutoMatch(rules[0], "https://x/common/login", "Enter password") {
		t.Fatal("stay-signed-in rule must not match the password page")
	}
	if !bitmAutoMatch(rules[1], "https://x/common/SAS/ProcessAuth", "anything") {
		t.Fatal("url rule should match")
	}
	if bitmAutoMatch(rules[1], "https://x/common/login", "anything") {
		t.Fatal("url rule must not match another path")
	}
}

func TestBitmMirrorDropsMetaRefresh(t *testing.T) {
	in := `<html><head><meta http-equiv="refresh" content="0;url=https://login.microsoftonline.com/x"></head><body>a</body></html>`
	out := bitmMirrorHTML(in, "https://login.microsoftonline.com/")
	if regexp.MustCompile(`(?i)http-equiv=["']?refresh`).MatchString(out) {
		t.Fatalf("meta refresh survived: %s", out)
	}
	if !regexp.MustCompile(`<base href="https://login\.microsoftonline\.com/">`).MatchString(out) {
		t.Fatalf("base must still point at the real origin: %s", out)
	}
}

func TestBitmDoneURL(t *testing.T) {
	b := &BitmSession{pl: &Phishlet{bitmDoneURL: "https://outlook.office.com/mail/"}}
	if got := b.doneURL(); got != "https://outlook.office.com/mail/" {
		t.Fatalf("declared done url ignored: %s", got)
	}
	b = &BitmSession{pl: &Phishlet{}}
	b.pl.login.domain = "login.microsoftonline.com"
	if got := b.doneURL(); got != "https://login.microsoftonline.com/" {
		t.Fatalf("fallback should be the login host: %s", got)
	}
}

func TestAlibabaBitmProfile(t *testing.T) {
	p := loadBitmProfile(t, filepath.Join("..", "phishlets", "Alibaba.yaml"))
	if !p.Bitm || p.bitmCast {
		t.Fatal("Alibaba must be bitm (native DOM mirror, not cast)")
	}
	if p.login.domain != "login.alibaba.com" {
		t.Fatalf("login domain wrong: %q", p.login.domain)
	}
	if got := p.BitmSelectors("user"); len(got) == 0 || got[0] != "input[name=email]" {
		t.Fatalf("user selector wrong: %v", got)
	}
	if got := p.BitmSelectors("pass"); len(got) == 0 || got[0] != "input[name=password]" {
		t.Fatalf("pass selector wrong: %v", got)
	}
	b := &BitmSession{pl: p}
	if !b.isAuthCookie("xman_t") || !b.isAuthCookie("xman_f") {
		t.Fatal("xman session cookies must confirm login")
	}
	if b.isAuthCookie("cna") {
		t.Fatal("analytics cookie must not confirm login")
	}
	if !b.cookieDomainOK(".alibaba.com") || b.cookieDomainOK(".google.com") {
		t.Fatal("cookie domain filter wrong for alibaba")
	}
}

func TestNeteaseBitmProfile(t *testing.T) {
	p := loadBitmProfile(t, filepath.Join("..", "phishlets", "Netease.yaml"))
	if !p.Bitm || p.bitmCast {
		t.Fatal("Netease must be bitm (native DOM mirror, not cast)")
	}
	if p.login.domain != "mail.163.com" {
		t.Fatalf("login domain wrong: %q", p.login.domain)
	}
	if got := p.BitmSelectors("user"); len(got) == 0 || got[0] != "input[name=email]" {
		t.Fatalf("user selector wrong: %v", got)
	}
	if got := p.BitmSelectors("pass"); len(got) == 0 || got[0] != "input[name=password]" {
		t.Fatalf("pass selector wrong: %v", got)
	}
	b := &BitmSession{pl: p}
	if !b.isAuthCookie("NTES_SESS") || !b.isAuthCookie("NTES_PASSPORT") {
		t.Fatal("URS cookies must confirm login")
	}
	if b.isAuthCookie("utid") {
		t.Fatal("widget cookie must not confirm login")
	}
}
