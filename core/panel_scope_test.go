package core

import (
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestViewerPhishletScope(t *testing.T) {
	cfg := &Config{general: &GeneralConfig{DashboardUsers: []DashboardUser{
		{Username: "alice", Password: "pw", Phishlets: []string{"Alibaba", "Mchina"}},
		{Username: "bob", Password: "pw2", Phishlets: []string{"Alibaba"}},
		{Username: "nobody", Password: "pw3"},
	}}}
	ds := &DashboardServer{config: &DashboardConfig{Username: "admin", Password: "adminpw"}, cfg: cfg}
	sessions := []*database.Session{
		{Id: 1, Phishlet: "Alibaba"},
		{Id: 2, Phishlet: "Mchina"},
		{Id: 3, Phishlet: "Netease"},
	}
	r := httptest.NewRequest("GET", "/api/v1/sessions", nil)
	r.SetBasicAuth("alice", "pw")
	got := ds.filterSessionsForRequest(r, sessions)
	if len(got) != 2 || got[0].Phishlet == "Netease" || got[1].Phishlet == "Netease" {
		t.Fatalf("viewer should only see its phishlets, got %+v", got)
	}
	if ds.inScope(r, sessions[2]) {
		t.Fatal("viewer must not see a foreign phishlet")
	}
	if !ds.inScope(r, sessions[0]) {
		t.Fatal("viewer must see an allowed phishlet")
	}

	// empty phishlet list means no access at all
	rn := httptest.NewRequest("GET", "/api/v1/sessions", nil)
	rn.SetBasicAuth("nobody", "pw3")
	if got := ds.filterSessionsForRequest(rn, sessions); len(got) != 0 {
		t.Fatalf("empty allowed list should hide every session, got %d", len(got))
	}

	// the global admin remains unrestricted
	ra := httptest.NewRequest("GET", "/api/v1/sessions", nil)
	ra.SetBasicAuth("admin", "adminpw")
	if got := ds.filterSessionsForRequest(ra, sessions); len(got) != 3 {
		t.Fatalf("admin should see every session, got %d", len(got))
	}
}

func TestViewerCampaignAndDynamicPhishlets(t *testing.T) {
	cfg := &Config{general: &GeneralConfig{DashboardUsers: []DashboardUser{
		{Username: "camp", Password: "pw", Phishlets: []string{"campaign"}},
		{Username: "dyn", Password: "pw2", Phishlets: []string{"dynamic", "campaign"}},
	}}}
	ds := &DashboardServer{config: &DashboardConfig{Username: "admin", Password: "adminpw"}, cfg: cfg}
	sessions := []*database.Session{
		{Id: 1, Phishlet: "campaign", Username: "lead@example.com"},
		{Id: 2, Phishlet: "dynamic", Username: "proton@example.com"},
		{Id: 3, Phishlet: "google"},
	}
	rc := httptest.NewRequest("GET", "/api/v1/sessions", nil)
	rc.SetBasicAuth("camp", "pw")
	got := ds.filterSessionsForRequest(rc, sessions)
	if len(got) != 1 || got[0].Id != 1 {
		t.Fatalf("campaign viewer should see only campaign leads, got %+v", got)
	}
	rd := httptest.NewRequest("GET", "/api/v1/sessions", nil)
	rd.SetBasicAuth("dyn", "pw2")
	got = ds.filterSessionsForRequest(rd, sessions)
	if len(got) != 2 {
		t.Fatalf("dynamic viewer should see dynamic + campaign, got %+v", got)
	}
}

func TestDashboardUsersAcceptsVirtualPhishlets(t *testing.T) {
	cfg := &Config{general: &GeneralConfig{DashboardUsers: []DashboardUser{}}, phishletNames: []string{"google"}}
	ds := &DashboardServer{cfg: cfg, config: &DashboardConfig{Username: "admin", Password: "adminpw"}}
	body := `{"users":[{"username":"dash","password":"pw","phishlets":["campaign","dynamic","google"]}]}`
	req := httptest.NewRequest("POST", "/api/v1/config/dashboard_users", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ds.handleDashboardUsersSet(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("save dashboard users status=%d body=%s", w.Code, w.Body.String())
	}
	users := cfg.GetDashboardUsers()
	if len(users) != 1 || len(users[0].Phishlets) != 3 {
		t.Fatalf("saved users = %+v", users)
	}
	seen := map[string]bool{}
	for _, p := range users[0].Phishlets {
		seen[p] = true
	}
	if !seen["campaign"] || !seen["dynamic"] || !seen["google"] {
		t.Fatalf("virtual phishlets dropped: %+v", users[0].Phishlets)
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
