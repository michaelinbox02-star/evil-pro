package core

import (
	"net/url"
	"strings"
	"testing"
)

// o365new and Msoft both declare login.microsoftonline.com as an original host
// but expose different phish hosts. Scoped rewriting must never mix them.
func TestSharedOrigHostMappingIsPhishletScoped(t *testing.T) {
	o365 := &Phishlet{
		Name: "o365new",
		proxyHosts: []ProxyHost{
			{phish_subdomain: "login", orig_subdomain: "login", domain: "microsoftonline.com"},
		},
	}
	msoft := &Phishlet{
		Name: "Msoft",
		Bitm: true,
		proxyHosts: []ProxyHost{
			{phish_subdomain: "signin", orig_subdomain: "login", domain: "microsoftonline.com"},
		},
	}
	cfg := &Config{
		phishlets: map[string]*Phishlet{
			"o365new": o365,
			"Msoft":   msoft,
		},
		phishletConfig: map[string]*PhishletConfig{
			"o365new": {Hostname: "workaccountshq.com", Enabled: true},
			"Msoft":   {Hostname: "workaccountshq.com", Enabled: true},
		},
	}
	p := &HttpProxy{cfg: cfg}

	if got, ok := p.replaceHostWithPhishedFor(o365, "login.microsoftonline.com"); !ok || got != "login.workaccountshq.com" {
		t.Errorf("o365 map = (%q, %v), want login.workaccountshq.com", got, ok)
	}
	if got, ok := p.replaceHostWithPhishedFor(msoft, "login.microsoftonline.com"); !ok || got != "signin.workaccountshq.com" {
		t.Errorf("Msoft map = (%q, %v), want signin.workaccountshq.com", got, ok)
	}
	if got, ok := p.replaceHostWithOriginalFor(o365, "login.workaccountshq.com"); !ok || got != "login.microsoftonline.com" {
		t.Errorf("o365 reverse map = (%q, %v), want login.microsoftonline.com", got, ok)
	}
	if got, ok := p.replaceHostWithOriginalFor(msoft, "login.workaccountshq.com"); ok {
		t.Errorf("Msoft must not reverse-map o365's phish host, got %q", got)
	}
	if got, ok := p.replaceUrlWithPhishedFor(o365, "https://login.microsoftonline.com/auth/login"); !ok || got != "https://login.workaccountshq.com/auth/login" {
		t.Errorf("o365 url map = (%q, %v)", got, ok)
	}

	u, _ := url.Parse("https://login.microsoftonline.com/auth?continue=" + url.QueryEscape("https://login.microsoftonline.com/common"))
	if !p.rewriteLocationQueryFor(o365, u) || strings.Contains(u.RawQuery, "login.workaccountshq.com") == false {
		t.Errorf("scoped query rewrite wrong: %s", u.String())
	}
	if strings.Contains(u.String(), "signin.workaccountshq.com") {
		t.Errorf("Msoft host leaked into o365 query rewrite: %s", u.String())
	}
}
