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

// Two BitM phishlets on one domain share bitm.<domain>; the shell's own host
// (?h=) must pick the right profile instead of a random map entry.
func TestBitmRequestPhishletUsesShellHost(t *testing.T) {
	cfg := &Config{
		phishlets: map[string]*Phishlet{
			"Msoft": {
				Name: "Msoft",
				Bitm: true,
				proxyHosts: []ProxyHost{
					{phish_subdomain: "signin", orig_subdomain: "login", domain: "microsoftonline.com"},
				},
			},
			"Mchina": {
				Name: "Mchina",
				Bitm: true,
				proxyHosts: []ProxyHost{
					{phish_subdomain: "mch", orig_subdomain: "login", domain: "made-in-china.com"},
				},
			},
		},
		phishletConfig: map[string]*PhishletConfig{
			"Msoft":  {Hostname: "example.com", Enabled: true},
			"Mchina": {Hostname: "example.com", Enabled: true},
		},
	}
	p := &HttpProxy{cfg: cfg}
	fallback := cfg.phishlets["Msoft"]

	if pl := p.bitmRequestPhishlet(fallback, "mch.example.com"); pl == nil || pl.Name != "Mchina" {
		t.Fatalf("mch host must resolve to Mchina, got %v", pl)
	}
	if pl := p.bitmRequestPhishlet(fallback, "mch.example.com:443"); pl == nil || pl.Name != "Mchina" {
		t.Fatalf("host with port must resolve to Mchina, got %v", pl)
	}
	if pl := p.bitmRequestPhishlet(fallback, "signin.example.com"); pl == nil || pl.Name != "Msoft" {
		t.Fatalf("signin host must resolve to Msoft, got %v", pl)
	}
	if pl := p.bitmRequestPhishlet(fallback, ""); pl != fallback {
		t.Fatalf("empty host must keep the fallback, got %v", pl)
	}
}
