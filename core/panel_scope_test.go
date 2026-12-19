package core

import (
	"net/http/httptest"
	"testing"

	"github.com/kgretzky/evilginx2/database"
)

func TestLureMatchesURL(t *testing.T) {
	ok := []string{
		"https://login.example.test/auth/login",
		"https://LOGIN.example.test/auth/login",
		"https://login.example.test./auth/login",
	}
	for _, u := range ok {
		if !lureMatchesURL("login.example.test", "/auth/login", u) {
			t.Errorf("%s should belong to the lure", u)
		}
	}
	bad := []string{
		"https://login.example.test/auth/promo", // other path
		"https://other.example.test/auth/login", // other host
		"https://login.example.test.evil.test/auth/login",
		"",
		"not a url",
	}
	for _, u := range bad {
		if lureMatchesURL("login.example.test", "/auth/login", u) {
			t.Errorf("%s should not belong to the lure", u)
		}
	}
}

func TestScopedSessionList(t *testing.T) {
	ds := &DashboardServer{}
	l := &Lure{Id: "lure-a", Hostname: "login.example.test", Path: "/auth/login"}
	sessions := []*database.Session{
		{Id: 1, LandingURL: "https://login.example.test/auth/login"},
		{Id: 2, LandingURL: "https://other.example.test/auth/login"},
		{Id: 3, LandingURL: "https://login.example.test/auth/promo"},
	}
	got := ds.scopedSessionList(l, sessions)
	if len(got) != 1 || got[0].Id != 1 {
		t.Fatalf("scope leaked or dropped sessions: %+v", got)
	}
	// nil lure means unscoped
	if n := len(ds.scopedSessionList(nil, sessions)); n != 3 {
		t.Fatalf("unscoped list must pass through, got %d", n)
	}
}

func TestScopeKeyIsStableAndDistinct(t *testing.T) {
	ds := &DashboardServer{config: &DashboardConfig{Password: "secret"}}
	a := &Lure{Id: "aaa"}
	b := &Lure{Id: "bbb"}
	if ds.scopeKey(a) == "" || ds.scopeKey(a) != ds.scopeKey(a) {
		t.Fatal("scope key must be stable")
	}
	if ds.scopeKey(a) == ds.scopeKey(b) {
		t.Fatal("different lures need different keys")
	}
	ds2 := &DashboardServer{config: &DashboardConfig{Password: "other"}}
	if ds.scopeKey(a) == ds2.scopeKey(a) {
		t.Fatal("key must depend on the dashboard password")
	}
}

func TestLureScopeByBasicAuth(t *testing.T) {
	l := &Lure{Id: "lure-a", Hostname: "login.example.test", Path: "/auth/login", ViewUser: "buyer", ViewPass: "s3cret"}
	other := &Lure{Id: "lure-b", Hostname: "other.example.test", Path: "/x"}
	ds := &DashboardServer{cfg: &Config{lures: []*Lure{l, other}}}

	r := httptest.NewRequest("GET", "/api/v1/sessions", nil)
	r.SetBasicAuth("buyer", "s3cret")
	got, ok := ds.scopeFromRequest(r)
	if !ok || got != l {
		t.Fatalf("basic-auth credentials should resolve to the lure, got %v ok=%v", got, ok)
	}
	r2 := httptest.NewRequest("GET", "/api/v1/sessions", nil)
	r2.SetBasicAuth("buyer", "wrong")
	if _, ok := ds.scopeFromRequest(r2); ok {
		t.Fatal("wrong password must not scope")
	}
	// a lure without view credentials must not match empty/blank auth
	ds.cfg.lures = []*Lure{other}
	r3 := httptest.NewRequest("GET", "/api/v1/sessions", nil)
	r3.SetBasicAuth("buyer", "s3cret")
	if _, ok := ds.scopeFromRequest(r3); ok {
		t.Fatal("lure without view credentials must not match")
	}
}
