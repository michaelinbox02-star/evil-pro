package core

import (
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
