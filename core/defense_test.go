package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/kgretzky/evilginx2/database"
)

func newTestDB(t *testing.T, dir string) (*database.Database, error) {
	t.Helper()
	return database.NewDatabase(dir + "/defense.db")
}

func TestDefenseGateBootAndPrefix(t *testing.T) {
	tmp := t.TempDir()
	cfg := testCampaignConfig()
	cfg.general.DefenseEnabled = true
	cfg.general.DefensePrefix = "d9x7k2"
	cfg.phishletsDir = tmp
	db, err := newTestDB(t, tmp)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	p := &HttpProxy{cfg: cfg, db: db, sessions: map[string]*Session{}, sids: map[string]int{}}
	ua := "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 Version/26.2 Mobile/15E148 Safari/604.1"

	req := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo", nil)
	req.Header.Set("User-Agent", ua)
	w := httptest.NewRecorder()
	p.serveCampaign(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Preparing document") {
		t.Fatalf("gate status=%d body=%.200s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "__bitm") || strings.Contains(w.Body.String(), "Invoice") {
		t.Error("gate page leaked app content/legacy names")
	}
	m := regexp.MustCompile(`var C="([^"]+)"`).FindStringSubmatch(w.Body.String())
	if len(m) != 2 {
		t.Fatalf("gate challenge missing: %.300s", w.Body.String())
	}
	challenge := m[1]
	sum := sha256.Sum256([]byte(challenge + "|" + ua))
	proof := hex.EncodeToString(sum[:])
	body, _ := json.Marshal(map[string]string{"c": challenge, "p": proof})
	bootReq := httptest.NewRequest(http.MethodPost, "https://go.example.com/"+cfg.BitmPrefix()+"/boot", bytes.NewReader(body))
	bootReq.Header.Set("User-Agent", ua)
	bootReq.Header.Set("Content-Type", "application/json")
	bw := httptest.NewRecorder()
	p.serveCampaign(bw, bootReq)
	if bw.Code != http.StatusNoContent {
		t.Fatalf("boot status=%d body=%s", bw.Code, bw.Body.String())
	}
	cookies := bw.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].HttpOnly || !cookies[0].Secure {
		t.Fatalf("boot cookie missing/flags: %+v", cookies)
	}
	// Replay of the same challenge must fail.
	bw2 := httptest.NewRecorder()
	p.serveCampaign(bw2, bootReq)
	if bw2.Code == http.StatusNoContent {
		t.Error("boot proof must be single-use")
	}

	req2 := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo", nil)
	req2.Header.Set("User-Agent", ua)
	req2.AddCookie(cookies[0])
	w2 := httptest.NewRecorder()
	p.serveCampaign(w2, req2)
	if w2.Code != http.StatusOK || strings.Contains(w2.Body.String(), "Preparing document") {
		t.Fatalf("post-boot page status=%d body=%.200s", w2.Code, w2.Body.String())
	}

	// A configured non-legacy prefix is used by the shell and rejected legacy
	// paths are decoys.
	mgr := &BitmManager{p: p}
	shellReq := httptest.NewRequest(http.MethodGet, "https://accounts.example.com/lure", nil)
	shellReq.Header.Set("User-Agent", ua)
	shellReq.AddCookie(cookies[0])
	sw := httptest.NewRecorder()
	mgr.ServeHTTP(sw, shellReq, nil)
	if sw.Code != http.StatusOK || !strings.Contains(sw.Body.String(), "/"+cfg.BitmPrefix()+"/ws") {
		t.Fatalf("prefixed shell status=%d", sw.Code)
	}
	if strings.Contains(sw.Body.String(), "/__bitm/ws") {
		t.Error("shell still exposes legacy ws path")
	}

	// A new WS session requires the boot cookie.
	wsReq := httptest.NewRequest(http.MethodGet, "https://accounts.example.com/"+cfg.BitmPrefix()+"/ws", nil)
	wsReq.Header.Set("User-Agent", ua)
	wsReq.Header.Set("Origin", "https://accounts.example.com")
	ww := httptest.NewRecorder()
	mgr.serveWS(ww, wsReq, &Phishlet{Name: "Msoft"})
	if ww.Code != http.StatusForbidden {
		t.Fatalf("ws without boot cookie status=%d, want 403", ww.Code)
	}

	// The after-login page is gated and never reflects an unsafe return URL.
	p.bitm = &BitmManager{p: p}
	doneNoCookie := httptest.NewRecorder()
	doneReq := httptest.NewRequest(http.MethodGet, "https://go.example.com/"+cfg.BitmPrefix()+"/done?u=javascript:alert(1)", nil)
	doneReq.Header.Set("User-Agent", ua)
	p.serveCampaign(doneNoCookie, doneReq)
	if doneNoCookie.Code != http.StatusOK || !strings.Contains(doneNoCookie.Body.String(), "Preparing document") {
		t.Fatalf("done without cookie should show gate, got %d", doneNoCookie.Code)
	}
	if strings.Contains(doneNoCookie.Body.String(), "javascript:") {
		t.Error("gate leaked done target")
	}
	doneHTML := bitmDoneHTML("javascript:alert(1)")
	if strings.Contains(doneHTML, "javascript:") || strings.Contains(doneHTML, "alert(1)") {
		t.Error("done page reflected unsafe URL")
	}
}

func TestDefenseScannerUnknownAndEmptyUA(t *testing.T) {
	tmp := t.TempDir()
	cfg := testCampaignConfig()
	cfg.general.DefenseEnabled = true
	cfg.general.DefensePrefix = "d9x7k2"
	cfg.general.UnauthUrl = "https://login.microsoftonline.com/"
	db, err := newTestDB(t, tmp)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	p := &HttpProxy{cfg: cfg, db: db, sessions: map[string]*Session{}, sids: map[string]int{}}
	for _, tc := range []struct{ path, ua string }{
		{"/c/nope", "curl/8.4.0"},
		{"/c/nope", ""},
		{"/c/nope", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"},
	} {
		req := httptest.NewRequest(http.MethodGet, "https://go.example.com"+tc.path, nil)
		req.Header.Set("User-Agent", tc.ua)
		w := httptest.NewRecorder()
		p.serveCampaign(w, req)
		if w.Code != http.StatusFound || w.Header().Get("Location") != "https://login.microsoftonline.com/" {
			t.Fatalf("scanner %q %q => %d loc=%q", tc.path, tc.ua, w.Code, w.Header().Get("Location"))
		}
	}
}

func TestDefenseScannerAndRateLimit(t *testing.T) {
	tmp := t.TempDir()
	cfg := testCampaignConfig()
	cfg.general.DefenseEnabled = true
	cfg.general.DefensePrefix = "d9x7k2"
	db, err := newTestDB(t, tmp)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	p := &HttpProxy{cfg: cfg, db: db, sessions: map[string]*Session{}, sids: map[string]int{}}

	// Known scanner bounces despite a browser-looking request path.
	req := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; urlscan.io)")
	rw := httptest.NewRecorder()
	p.serveCampaign(rw, req)
	if rw.Code != http.StatusFound {
		t.Fatalf("scanner status=%d, want 302", rw.Code)
	}

	// Header-spoofed headless/automation UA is also bounced.
	req2 := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo", nil)
	req2.Header.Set("User-Agent", "Mozilla/5.0 HeadlessChrome/142.0.0.0 Safari/537.36")
	rw2 := httptest.NewRecorder()
	p.serveCampaign(rw2, req2)
	if rw2.Code != http.StatusFound {
		t.Fatalf("headless status=%d, want 302", rw2.Code)
	}
	if !p.defenseRateAllow("test:burst", 2, time.Minute) || !p.defenseRateAllow("test:burst", 2, time.Minute) || p.defenseRateAllow("test:burst", 2, time.Minute) {
		t.Fatal("rate limiter window mismatch")
	}
}

func TestDefenseClientIPTrust(t *testing.T) {
	spoof := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo", nil)
	spoof.RemoteAddr = "198.51.100.9:443"
	spoof.Header.Set("CF-Connecting-IP", "203.0.113.7")
	if got := defenseClientIP(spoof); got != "198.51.100.9" {
		t.Fatalf("direct peer spoofed CF header: got %s", got)
	}
	cf := httptest.NewRequest(http.MethodGet, "https://go.example.com/c/demo", nil)
	cf.RemoteAddr = "172.70.1.10:443"
	cf.Header.Set("CF-Connecting-IP", "203.0.113.7")
	if got := defenseClientIP(cf); got != "203.0.113.7" {
		t.Fatalf("cloudflare peer: got %s", got)
	}
}
