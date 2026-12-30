package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kgretzky/evilginx2/database"
)

func TestSessionsClearResetsStatsAndLiveMaps(t *testing.T) {
	db, err := database.NewDatabase(filepath.Join(t.TempDir(), "sessions.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	hp := &HttpProxy{
		sessions: map[string]*Session{
			"tok-1": {Id: "tok-1", Custom: map[string]string{}},
			"tok-2": {Id: "tok-2", Custom: map[string]string{}},
		},
		sids: map[string]int{"tok-1": 1, "tok-2": 2},
	}
	ds := &DashboardServer{db: db, cfg: testCampaignConfig(), hp: hp, config: &DashboardConfig{Username: "admin", Password: "pw"}}

	if err := db.CreateSession("tok-1", "dynamic", "https://go.example/c/demo", "ua", "198.51.100.10"); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateSession("tok-2", "dynamic", "https://go.example/c/demo", "ua", "198.51.100.11"); err != nil {
		t.Fatal(err)
	}
	// Mark one row authenticated so the headline stat is non-zero before clearing.
	list, err := db.ListSessions()
	if err != nil || len(list) != 2 {
		t.Fatalf("seed sessions: n=%d err=%v", len(list), err)
	}
	_ = db.SetSessionUsername(list[0].SessionId, "lead@yahoo.com")
	_ = db.SetSessionPassword(list[0].SessionId, "secret")
	_ = db.SetSessionStage(list[0].SessionId, database.StageAuthenticated)

	overview := func() map[string]interface{} {
		t.Helper()
		w := httptest.NewRecorder()
		ds.handleOverview(w, httptest.NewRequest(http.MethodGet, "https://panel.example/api/v1/overview", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("overview status=%d body=%s", w.Code, w.Body.String())
		}
		var out map[string]interface{}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	before := overview()
	if int(before["total_sessions"].(float64)) != 2 {
		t.Fatalf("before total_sessions = %v", before["total_sessions"])
	}
	if int(before["authenticated"].(float64)) != 1 {
		t.Fatalf("before authenticated = %v", before["authenticated"])
	}
	if int(before["active_sessions"].(float64)) != 2 {
		t.Fatalf("before active_sessions = %v", before["active_sessions"])
	}

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "https://panel.example/api/v1/sessions/clear", strings.NewReader("{}"))
	ds.handleSessionsClear(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("clear status=%d body=%s", w.Code, w.Body.String())
	}
	var cleared map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &cleared); err != nil {
		t.Fatal(err)
	}
	if int(cleared["deleted"].(float64)) != 2 {
		t.Fatalf("deleted = %v, want 2", cleared["deleted"])
	}
	if remaining, err := db.ListSessions(); err != nil || len(remaining) != 0 {
		t.Fatalf("sessions remain after clear: n=%d err=%v", len(remaining), err)
	}
	if len(hp.sessions) != 0 || len(hp.sids) != 0 {
		t.Fatalf("live maps not cleared: sessions=%d sids=%d", len(hp.sessions), len(hp.sids))
	}

	after := overview()
	for _, key := range []string{"total_sessions", "with_tokens", "no_tokens", "authenticated", "credentials_only", "partial", "unique_ips", "active_sessions", "last_capture"} {
		if got := int(after[key].(float64)); got != 0 {
			t.Errorf("after clear %s = %d, want 0", key, got)
		}
	}
	if pls, _ := after["top_phishlets"].([]interface{}); len(pls) != 0 {
		t.Errorf("after clear top_phishlets = %v, want empty", pls)
	}
}
