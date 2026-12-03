package core

import (
	"net/url"
	"testing"
)

// Google returns via ?continue=<provider url>, plain or URL-encoded. The Location
// host rewrite never sees those, so they must be rewritten in the query too.
func TestRewriteLocationQuery(t *testing.T) {
	cfg := &Config{
		phishlets: map[string]*Phishlet{
			"google": {
				Name: "google",
				proxyHosts: []ProxyHost{
					{phish_subdomain: "accounts", orig_subdomain: "accounts", domain: "google.com"},
				},
			},
		},
		phishletConfig: map[string]*PhishletConfig{
			"google": {Hostname: "example.com", Enabled: true},
		},
	}
	p := &HttpProxy{cfg: cfg}

	cases := []string{
		"https://accounts.google.com/?prompt=login",
		"https://accounts.google.com%2F%3Fprompt%3Dlogin",
	}
	for _, c := range cases {
		u, err := url.Parse("https://accounts.example.com/ServiceLogin?continue=" + url.QueryEscape(c))
		if err != nil {
			t.Fatal(err)
		}
		if !p.rewriteLocationQuery(u) {
			t.Fatalf("%s: not rewritten", c)
		}
		if got := u.Query().Get("continue"); got != "https://accounts.example.com/?prompt=login" &&
			got != "https://accounts.example.com%2F%3Fprompt%3Dlogin" {
			t.Errorf("%s: continue = %q", c, got)
		}
	}

	// unrelated values are left alone
	u, _ := url.Parse("https://accounts.example.com/x?foo=bar")
	if p.rewriteLocationQuery(u) {
		t.Error("unrelated query must not change")
	}
}
