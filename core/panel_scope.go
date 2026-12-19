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

// ---------------------------------------------------------------------------
// Phishlet-scoped dashboard viewers
// ---------------------------------------------------------------------------

// viewerByCredentials returns the restricted viewer whose username and password
// match (both must be non-empty).
func (ds *DashboardServer) viewerByCredentials(user, pass string) *DashboardUser {
	if ds == nil || ds.cfg == nil || user == "" || pass == "" {
		return nil
	}
	users := ds.cfg.GetDashboardUsers()
	for i := range users {
		u := &users[i]
		if u.Username == user && hmac.Equal([]byte(u.Password), []byte(pass)) {
			return u
		}
	}
	return nil
}

// viewerByUsername finds a viewer by username (used for persisted tokens).
func (ds *DashboardServer) viewerByUsername(user string) *DashboardUser {
	if ds == nil || ds.cfg == nil || user == "" {
		return nil
	}
	users := ds.cfg.GetDashboardUsers()
	for i := range users {
		if users[i].Username == user {
			return &users[i]
		}
	}
	return nil
}

// viewerByBasicAuth returns the restricted viewer matching the request's Basic
// Auth header.
func (ds *DashboardServer) viewerByBasicAuth(r *http.Request) *DashboardUser {
	u, p, ok := r.BasicAuth()
	if !ok {
		return nil
	}
	return ds.viewerByCredentials(u, p)
}

func viewerPhishletSet(v *DashboardUser) map[string]bool {
	if v == nil {
		return map[string]bool{}
	}
	set := make(map[string]bool, len(v.Phishlets))
	for _, name := range v.Phishlets {
		if name != "" {
			set[name] = true
		}
	}
	return set
}

// phishletScopeFromRequest resolves a restricted viewer from Basic Auth or a
// persisted panel token. The global admin and lure-only links return
// restricted=false (unrestricted). An empty allowed list on a viewer means the
// viewer can see no sessions.
func (ds *DashboardServer) phishletScopeFromRequest(r *http.Request) (string, map[string]bool, bool) {
	adminUser, adminPass := ds.creds()
	if bu, bp, ok := r.BasicAuth(); ok && bu != "" {
		if bu == adminUser && bp == adminPass {
			return adminUser, nil, false
		}
		if v := ds.viewerByCredentials(bu, bp); v != nil {
			return v.Username, viewerPhishletSet(v), true
		}
	}
	tok := ""
	if c, err := r.Cookie(panelCookieName); err == nil {
		tok = c.Value
	}
	if tok == "" {
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			tok = strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
		}
	}
	if tok != "" {
		if u, ok := ds.tokenUser(tok); ok {
			if adminUser != "" && u == adminUser {
				return u, nil, false
			}
			if v := ds.viewerByUsername(u); v != nil {
				return v.Username, viewerPhishletSet(v), true
			}
		}
	}
	if l := ds.lureByBasicAuth(r); l != nil {
		return l.ViewUser, nil, false
	}
	return "", nil, false
}

// filterSessionsForRequest applies both restrictions a request may carry: the
// viewer's allowed phishlets and any lure scope (query pair or per-lure auth).
func (ds *DashboardServer) filterSessionsForRequest(r *http.Request, sessions []*database.Session) []*database.Session {
	if _, allowed, restricted := ds.phishletScopeFromRequest(r); restricted {
		out := make([]*database.Session, 0, len(sessions))
		for _, s := range sessions {
			if s != nil && allowed[s.Phishlet] {
				out = append(out, s)
			}
		}
		sessions = out
	}
	if l, ok := ds.scopeFromRequest(r); ok {
		sessions = ds.scopedSessionList(l, sessions)
	}
	return sessions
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
	if s == nil {
		return false
	}
	if _, allowed, restricted := ds.phishletScopeFromRequest(r); restricted {
		if !allowed[s.Phishlet] {
			return false
		}
	}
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
