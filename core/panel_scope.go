package core

// Lure-scoped dashboard views.
//
// A buyer must be able to watch their own lure without seeing every other
// lure's sessions. The scope is a lure id plus a key derived from the dashboard
// password, so no extra secret has to be stored or handed around: the key cannot
// be guessed without the password, and it can be regenerated at any time by
// asking for the lure list again.
//
// Sessions are matched by their landing URL (host + path), not stored with a
// lure id, so the filter also covers captures made before this existed.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"

	"github.com/kgretzky/evilginx2/database"
)

const panelScopeParam = "lure"
const panelScopeKeyParam = "k"

// scopeKey is the per-lure view key. Length is enough to be unguessable in a URL
// while staying copy-pasteable.
func (ds *DashboardServer) scopeKey(l *Lure) string {
	if l == nil || l.Id == "" {
		return ""
	}
	_, pass := ds.creds()
	mac := hmac.New(sha256.New, []byte(pass))
	mac.Write([]byte("lure-scope:" + l.Id))
	return hex.EncodeToString(mac.Sum(nil))[:24]
}

// lureByBasicAuth returns the lure whose per-lure view credentials match the
// request's Basic Auth header (both user and password must be set on the lure).
func (ds *DashboardServer) lureByBasicAuth(r *http.Request) *Lure {
	u, p, ok := r.BasicAuth()
	if !ok || u == "" || p == "" || ds.cfg == nil {
		return nil
	}
	for _, l := range ds.cfg.GetLures() {
		if l == nil || l.ViewUser == "" || l.ViewPass == "" {
			continue
		}
		if u == l.ViewUser && hmac.Equal([]byte(l.ViewPass), []byte(p)) {
			return l
		}
	}
	return nil
}

// scopeFromRequest resolves the request's lure scope: a per-lure Basic Auth
// login (no query params needed) wins, else ?lure=<id>&k=<key>. It reports
// false when the request is unscoped or the key is wrong.
func (ds *DashboardServer) scopeFromRequest(r *http.Request) (*Lure, bool) {
	if l := ds.lureByBasicAuth(r); l != nil {
		return l, true
	}
	q := r.URL.Query()
	id := q.Get(panelScopeParam)
	key := q.Get(panelScopeKeyParam)
	if id == "" || key == "" {
		return nil, false
	}
	var l *Lure
	for _, x := range ds.cfg.GetLures() {
		if x.Id == id {
			l = x
			break
		}
	}
	if l == nil {
		return nil, false
	}
	want := ds.scopeKey(l)
	if want == "" || !hmac.Equal([]byte(want), []byte(key)) {
		return nil, false
	}
	return l, true
}

// scopedSessionList keeps only the sessions whose landing URL belongs to the
// lure. A lure with no hostname uses its phishlet's landing host.
func (ds *DashboardServer) scopedSessionList(l *Lure, sessions []*database.Session) []*database.Session {
	if l == nil {
		return sessions
	}
	host, path := ds.lureLanding(l)
	if host == "" || path == "" {
		return sessions[:0]
	}
	out := make([]*database.Session, 0, len(sessions))
	for _, s := range sessions {
		if lureMatchesURL(host, path, s.LandingURL) {
			out = append(out, s)
		}
	}
	return out
}

// lureLanding resolves the host and path a lure is served on.
func (ds *DashboardServer) lureLanding(l *Lure) (string, string) {
	host := strings.ToLower(strings.TrimSpace(l.Hostname))
	if host == "" {
		if pl, err := ds.cfg.GetPhishlet(l.Phishlet); err == nil {
			host = strings.ToLower(pl.GetLandingPhishHost())
		}
	}
	return host, l.Path
}

// lureMatchesURL reports whether a captured landing URL was served by this lure.
func lureMatchesURL(host, path, landingURL string) bool {
	u, err := url.Parse(landingURL)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(strings.TrimSuffix(u.Host, "."), strings.TrimSuffix(host, ".")) && u.Path == path
}

// inScope decides whether a single session may be shown to a scoped viewer.
// Unscoped requests (no lure param) always pass.
func (ds *DashboardServer) inScope(r *http.Request, s *database.Session) bool {
	l, ok := ds.scopeFromRequest(r)
	if !ok {
		return true
	}
	host, path := ds.lureLanding(l)
	return lureMatchesURL(host, path, s.LandingURL)
}

// scopeQuery builds "lure=…&k=…" for links a scoped viewer follows.
func (ds *DashboardServer) scopeQuery(l *Lure) string {
	if l == nil {
		return ""
	}
	return panelScopeParam + "=" + url.QueryEscape(l.Id) + "&" + panelScopeKeyParam + "=" + url.QueryEscape(ds.scopeKey(l))
}
