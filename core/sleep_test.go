package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSleepModeTurnsPublicLinksOffAndKeepsDashboard(t *testing.T) {
	tmp := t.TempDir()
	cfg := testCampaignConfig()
	cfg.general.DashboardSubdomain = "panel"
	cfg.general.UnauthUrl = "https://login.microsoftonline.com/"
	db, err := newTestDB(t, tmp)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	p := &HttpProxy{cfg: cfg, db: db, sessions: map[string]*Session{}, sids: map[string]int{}}
	p.dashboardHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	p.bitm = &BitmManager{p: p, sessions: map[string]*BitmSession{}}
	ua := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"

	if p.isDashboardHost("panel.example.com") != true {
		t.Fatal("dashboard host must be exempt from sleep")
	}
	if p.isDashboardHost("go.example.com") {
		t.Fatal("public host must not be treated as dashboard")
	}

	// Sleeping blocks campaign links with a clean decoy redirect.
	if err := p.SetSleeping(true); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo", nil)
	req.Header.Set("User-Agent", ua)
	w := httptest.NewRecorder()
	p.serveCampaign(w, req)
	if w.Code != http.StatusFound || w.Header().Get("Location") != "https://login.microsoftonline.com/" {
		t.Fatalf("sleeping campaign status=%d location=%q", w.Code, w.Header().Get("Location"))
	}
	if !strings.EqualFold(w.Header().Get("Connection"), "close") {
		t.Fatalf("sleep response must close connection, got %q", w.Header().Get("Connection"))
	}

	// BitM shell hosts and WebSocket handshakes are off too.
	breq := httptest.NewRequest(http.MethodGet, "https://accounts.example.com/lure", nil)
	breq.Header.Set("User-Agent", ua)
	bw := httptest.NewRecorder()
	p.bitm.ServeHTTP(bw, breq, &Phishlet{Name: "google"})
	if bw.Code != http.StatusFound || bw.Header().Get("Location") != "https://login.microsoftonline.com/" {
		t.Fatalf("sleeping bitm status=%d location=%q", bw.Code, bw.Header().Get("Location"))
	}
	wsReq := httptest.NewRequest(http.MethodGet, "https://bitm.example.com/__bitm/ws", nil)
	wsReq.Header.Set("User-Agent", ua)
	wsReq.Header.Set("Upgrade", "websocket")
	wsRec := httptest.NewRecorder()
	p.bitm.ServeHTTP(wsRec, wsReq, &Phishlet{Name: "google"})
	if wsRec.Code != http.StatusServiceUnavailable || !strings.Contains(wsRec.Body.String(), `"sleep"`) {
		t.Fatalf("sleeping ws status=%d body=%s", wsRec.Code, wsRec.Body.String())
	}

	// Waking restores links immediately.
	if err := p.SetSleeping(false); err != nil {
		t.Fatal(err)
	}
	w2 := httptest.NewRecorder()
	p.serveCampaign(w2, req)
	if w2.Code != http.StatusOK || strings.Contains(w2.Header().Get("Location"), "login.microsoftonline.com") {
		t.Fatalf("awake campaign status=%d location=%q", w2.Code, w2.Header().Get("Location"))
	}
}

func TestDashboardSleepAPI(t *testing.T) {
	tmp := t.TempDir()
	cfg := testCampaignConfig()
	db, err := newTestDB(t, tmp)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	p := &HttpProxy{cfg: cfg, db: db, sessions: map[string]*Session{}, sids: map[string]int{}}
	ds := &DashboardServer{cfg: cfg, db: db, hp: p, config: &DashboardConfig{Username: "admin", Password: "pw"}}
	get := httptest.NewRecorder()
	ds.handleSleep(get, httptest.NewRequest(http.MethodGet, "https://panel.example.com/api/v1/sleep", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"sleeping":false`) {
		t.Fatalf("GET sleep: %d %s", get.Code, get.Body.String())
	}
	body, _ := json.Marshal(map[string]bool{"sleeping": true})
	post := httptest.NewRecorder()
	ds.handleSleep(post, httptest.NewRequest(http.MethodPost, "https://panel.example.com/api/v1/sleep", strings.NewReader(string(body))))
	if post.Code != http.StatusOK || !strings.Contains(post.Body.String(), `"sleeping":true`) || !cfg.IsSleeping() {
		t.Fatalf("POST sleep: %d %s sleeping=%v", post.Code, post.Body.String(), cfg.IsSleeping())
	}
}
