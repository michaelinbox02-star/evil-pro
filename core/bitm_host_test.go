package core

import "testing"

// The bitm transport host must resolve to its phishlet, and only for phishlets
// that actually opted in.
func TestBitmPhishletFor(t *testing.T) {
	cfg := &Config{
		phishlets: map[string]*Phishlet{
			"google": {
				Name: "google",
				Bitm: true,
				proxyHosts: []ProxyHost{
					{phish_subdomain: "accounts", orig_subdomain: "accounts", domain: "google.com"},
				},
			},
			"o365new": {
				Name: "o365new",
				proxyHosts: []ProxyHost{
					{phish_subdomain: "login", orig_subdomain: "login", domain: "microsoftonline.com"},
				},
			},
		},
		phishletConfig: map[string]*PhishletConfig{
			"google":  {Hostname: "example.com", Enabled: true},
			"o365new": {Hostname: "example.com", Enabled: true},
		},
	}
	p := &HttpProxy{cfg: cfg}

	if pl := p.bitmPhishletFor("accounts.example.com"); pl == nil || pl.Name != "google" {
		t.Errorf("phish host must resolve: %v", pl)
	}
	if pl := p.bitmPhishletFor("bitm.example.com"); pl == nil || pl.Name != "google" {
		t.Errorf("transport host must resolve to the bitm phishlet: %v", pl)
	}
	if pl := p.bitmPhishletFor("login.example.com"); pl != nil {
		t.Errorf("a proxied phishlet must not be picked up: %v", pl)
	}
	if pl := p.bitmPhishletFor("bitm.other.com"); pl != nil {
		t.Errorf("unknown domain must not resolve: %v", pl)
	}
}
