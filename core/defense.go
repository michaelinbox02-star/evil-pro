package core

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defenseCookieTTL     = 2 * time.Hour
	defenseChallengeTTL  = 5 * time.Minute
	defenseChallengeSize = 8 << 10
)

// defenseState is in-memory only: rate-limit counters and used boot nonces.
// It is zero-value usable so tests that build HttpProxy literals still work.
type defenseState struct {
	mu    sync.Mutex
	rates map[string]*defenseRate
	used  map[string]int64
}

type defenseRate struct {
	start int64
	count int
}

// DefenseEnabled reports the opt-in security gate. Existing configs/tests
// without the field keep their old behavior; production enables it explicitly.
func (c *Config) DefenseEnabled() bool {
	return c != nil && c.general != nil && c.general.DefenseEnabled
}

// BitmPrefix returns the URL prefix for internal transport and boot endpoints.
// Older configs default to __bitm so existing tests and saved links still work.
func (c *Config) BitmPrefix() string {
	p := ""
	if c != nil && c.general != nil {
		p = strings.Trim(strings.TrimSpace(c.general.DefensePrefix), "/")
	}
	if p == "" {
		return "__bitm"
	}
	var b strings.Builder
	for _, r := range strings.ToLower(p) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if len(out) < 4 || len(out) > 48 {
		return "__bitm"
	}
	return out
}

func (c *Config) BitmPath(sub string) string {
	sub = strings.TrimPrefix(strings.TrimSpace(sub), "/")
	if sub == "" {
		return "/" + c.BitmPrefix()
	}
	return "/" + c.BitmPrefix() + "/" + sub
}

var defenseCloudflareNets = func() []*net.IPNet {
	cidrs := []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
		"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

// defenseTrustedProxy reports whether the direct TCP peer is Cloudflare (or a
// local reverse proxy). Only then is CF-Connecting-IP trusted; direct origin
// requests cannot spoof the visitor IP.
func defenseTrustedProxy(host string) bool {
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	for _, n := range defenseCloudflareNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// defenseClientIP returns the visitor IP, trusting Cloudflare's header only
// when the connection actually came from a Cloudflare edge address.
func defenseClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	remote := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(remote); err == nil {
		remote = h
	}
	if defenseTrustedProxy(remote) {
		if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
			if ip := net.ParseIP(cf); ip != nil {
				return ip.String()
			}
		}
		if ip := net.ParseIP(remote); ip != nil && ip.IsLoopback() {
			for _, h := range []string{"X-Forwarded-For", "True-Client-IP", "X-Real-IP"} {
				v := strings.TrimSpace(strings.Split(r.Header.Get(h), ",")[0])
				if ip := net.ParseIP(v); ip != nil {
					return ip.String()
				}
			}
		}
	}
	if ip := net.ParseIP(remote); ip != nil {
		return ip.String()
	}
	return remote
}

func (p *HttpProxy) defenseSecret() string {
	if p == nil || p.cfg == nil {
		return "evil-pro-defense"
	}
	if s := p.cfg.GetCampaignSecret(); s != "" {
		return s
	}
	return "evil-pro-defense"
}

func (p *HttpProxy) defenseCookieName() string {
	sum := sha256.Sum256([]byte("defense-cookie|" + p.cfg.BitmPrefix() + "|" + p.defenseSecret()))
	return "_" + hex.EncodeToString(sum[:6])
}

func defenseHMAC(secret, msg string) string {
	m := hmac.New(sha256.New, []byte(secret))
	_, _ = m.Write([]byte(msg))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func defenseUAHash(r *http.Request) string {
	ua := ""
	if r != nil {
		ua = r.Header.Get("User-Agent")
	}
	sum := sha256.Sum256([]byte(ua))
	return hex.EncodeToString(sum[:8])
}

func (p *HttpProxy) setDefenseCookie(w http.ResponseWriter, r *http.Request) {
	exp := time.Now().Add(defenseCookieTTL).Unix()
	payload := fmt.Sprintf("%d|%s", exp, defenseUAHash(r))
	val := base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + defenseHMAC(p.defenseSecret(), "cookie|"+payload)
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	base := p.campaignBaseDomain()
	domain := ""
	if base != "" && (host == base || strings.HasSuffix(host, "."+base)) {
		domain = "." + base
	}
	http.SetCookie(w, &http.Cookie{
		Name: p.defenseCookieName(), Value: val, Path: "/", Domain: domain,
		MaxAge: int(defenseCookieTTL.Seconds()), HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (p *HttpProxy) validDefenseCookie(r *http.Request) bool {
	if r == nil {
		return false
	}
	ck, err := r.Cookie(p.defenseCookieName())
	if err != nil || ck.Value == "" {
		return false
	}
	parts := strings.SplitN(ck.Value, ".", 2)
	if len(parts) != 2 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	payload := string(raw)
	if subtle.ConstantTimeCompare([]byte(defenseHMAC(p.defenseSecret(), "cookie|"+payload)), []byte(parts[1])) != 1 {
		return false
	}
	kv := strings.SplitN(payload, "|", 2)
	if len(kv) != 2 {
		return false
	}
	exp, err := strconv.ParseInt(kv[0], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(kv[1]), []byte(defenseUAHash(r))) == 1
}

func (p *HttpProxy) newDefenseChallenge() string {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		nonce = []byte(fmt.Sprintf("%d", time.Now().UnixNano()))
	}
	exp := time.Now().Add(defenseChallengeTTL).Unix()
	payload := fmt.Sprintf("%d|%s", exp, hex.EncodeToString(nonce))
	combined := payload + "|" + defenseHMAC(p.defenseSecret(), "boot|"+payload)
	return base64.RawURLEncoding.EncodeToString([]byte(combined))
}

func (p *HttpProxy) verifyDefenseProof(r *http.Request, challenge, proof string) bool {
	if challenge == "" || proof == "" {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(challenge)
	if err != nil {
		return false
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 3 {
		return false
	}
	payload := parts[0] + "|" + parts[1]
	if subtle.ConstantTimeCompare([]byte(defenseHMAC(p.defenseSecret(), "boot|"+payload)), []byte(parts[2])) != 1 {
		return false
	}
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	sum := sha256.Sum256([]byte(challenge + "|" + r.Header.Get("User-Agent")))
	want := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(proof))), []byte(want)) != 1 {
		return false
	}
	now := time.Now().Unix()
	p.defense.mu.Lock()
	if p.defense.used == nil {
		p.defense.used = make(map[string]int64)
	}
	if _, seen := p.defense.used[parts[1]]; seen {
		p.defense.mu.Unlock()
		return false
	}
	p.defense.used[parts[1]] = exp
	if len(p.defense.used) > 4096 {
		for k, e := range p.defense.used {
			if e < now {
				delete(p.defense.used, k)
			}
		}
	}
	p.defense.mu.Unlock()
	return true
}

func (d *defenseState) rateAllow(key string, limit int, window time.Duration) bool {
	if limit <= 0 || window <= 0 {
		return true
	}
	now := time.Now().UnixNano()
	win := int64(window)
	if win <= 0 {
		win = int64(time.Minute)
	}
	slot := now / win
	d.mu.Lock()
	if d.rates == nil {
		d.rates = make(map[string]*defenseRate)
	}
	r := d.rates[key]
	if r == nil || r.start != slot {
		r = &defenseRate{start: slot}
		d.rates[key] = r
	}
	r.count++
	allow := r.count <= limit
	if len(d.rates) > 8192 {
		cutoff := slot - 2
		for k, v := range d.rates {
			if v.start < cutoff {
				delete(d.rates, k)
			}
		}
	}
	d.mu.Unlock()
	return allow
}

func (p *HttpProxy) defenseRateAllow(key string, limit int, window time.Duration) bool {
	if p == nil {
		return true
	}
	return p.defense.rateAllow(key, limit, window)
}

func defenseGateHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
}

func (p *HttpProxy) serveDefenseGate(w http.ResponseWriter, r *http.Request) {
	challenge := p.newDefenseChallenge()
	bootPath := p.cfg.BitmPath("boot")
	cq, _ := json.Marshal(challenge)
	bq, _ := json.Marshal(bootPath)
	defenseGateHeaders(w)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	page := `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
		`<meta name="robots" content="noindex,nofollow"><title>Preparing document</title><style>` +
		`html,body{height:100%;margin:0}body{display:flex;align-items:center;justify-content:center;background:#f5f5f5;color:#4b5563;font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif}` +
		`.box{text-align:center}.spin{width:26px;height:26px;margin:0 auto 14px;border:2px solid #e2e5e9;border-top-color:#9ca3af;border-radius:50%;animation:s .8s linear infinite}@keyframes s{to{transform:rotate(360deg)}}` +
		`</style></head><body><div class="box"><div class="spin"></div><div id="m">Preparing document…</div></div><script>` +
		`(function(){var C=` + string(cq) + `,B=` + string(bq) + `,tries=0;function hx(b){var s="";var a=new Uint8Array(b);for(var i=0;i<a.length;i++){s+=("0"+a[i].toString(16)).slice(-2)}return s}` +
		`function go(){if(!window.crypto||!crypto.subtle||!window.TextEncoder){setTimeout(go,500);return}` +
		`crypto.subtle.digest("SHA-256",new TextEncoder().encode(C+"|"+navigator.userAgent)).then(function(d){return fetch(B,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json"},body:JSON.stringify({c:C,p:hx(d)})})}).then(function(r){if(r.ok){location.reload();return}tries++;if(tries>4){document.getElementById("m").textContent="Unable to load document. Please refresh.";return}setTimeout(function(){location.reload()},700)}).catch(function(){tries++;if(tries>5){document.getElementById("m").textContent="Unable to load document. Please refresh.";return}setTimeout(go,800)})}` +
		`setTimeout(go,120)})();</script></body></html>`
	_, _ = io.WriteString(w, page)
}

// handleDefenseBoot handles GET (gate page) and POST (proof -> cookie).
func (p *HttpProxy) handleDefenseBoot(w http.ResponseWriter, r *http.Request) bool {
	if p == nil || p.cfg == nil || !p.cfg.DefenseEnabled() {
		return false
	}
	if r.URL.Path != p.cfg.BitmPath("boot") {
		return false
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		p.serveDefenseGate(w, r)
		return true
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return true
	}
	ip := defenseClientIP(r)
	if !p.defenseRateAllow("boot:"+ip, 60, time.Minute) {
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	}
	var in struct {
		C string `json:"c"`
		P string `json:"p"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, defenseChallengeSize)
	if json.NewDecoder(r.Body).Decode(&in) != nil || !p.verifyDefenseProof(r, in.C, in.P) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"t":"forbidden"}`)
		return true
	}
	p.setDefenseCookie(w, r)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
	return true
}

func (p *HttpProxy) defenseNeedsGate(r *http.Request) bool {
	return p != nil && p.cfg != nil && p.cfg.DefenseEnabled() && !p.validDefenseCookie(r)
}

// defenseMaybeGate serves the neutral JS boot page when no valid cookie exists.
// Returns true when the response has been written.
func (p *HttpProxy) defenseMaybeGate(w http.ResponseWriter, r *http.Request) bool {
	if !p.defenseNeedsGate(r) {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusForbidden)
		return true
	}
	p.serveDefenseGate(w, r)
	return true
}

func (p *HttpProxy) defenseBounceURL(pl *Phishlet) string {
	if p == nil || p.cfg == nil {
		return ""
	}
	if pl != nil {
		if unauth, ok := p.cfg.GetSiteUnauthUrl(pl.Name); ok && strings.TrimSpace(unauth) != "" {
			return strings.TrimSpace(unauth)
		}
		if pl.login.domain != "" {
			path := pl.login.path
			if path == "" {
				path = "/"
			}
			return "https://" + pl.login.domain + path
		}
	}
	if u := strings.TrimSpace(p.cfg.general.UnauthUrl); u != "" {
		return u
	}
	return ""
}

func (p *HttpProxy) defenseBounce(w http.ResponseWriter, r *http.Request, pl *Phishlet) bool {
	u := p.defenseBounceURL(pl)
	if u == "" {
		return false
	}
	if parsed, err := url.Parse(u); err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return false
	}
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	http.Redirect(w, r, u, http.StatusFound)
	return true
}

// defenseRateLimited writes a plain 429 and returns true.
func (p *HttpProxy) defenseRateLimited(w http.ResponseWriter, key string, limit int, window time.Duration) bool {
	if p.defenseRateAllow(key, limit, window) {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", strconv.Itoa(int(window.Seconds())))
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = io.WriteString(w, "Too many requests")
	return true
}

// bitmShellPage returns the viewer HTML with internal URLs rewritten to the
// configured deployment prefix.
func (p *HttpProxy) bitmShellPage() string {
	prefix := "__bitm"
	if p != nil && p.cfg != nil {
		prefix = p.cfg.BitmPrefix()
	}
	if prefix == "__bitm" {
		return bitmShellHTML
	}
	return strings.ReplaceAll(bitmShellHTML, "/__bitm/", "/"+prefix+"/")
}

func (p *HttpProxy) isBitmRootPath(raw string) bool {
	raw = strings.Trim(raw, "/")
	if raw == "" {
		return false
	}
	pref := "__bitm"
	if p != nil && p.cfg != nil {
		pref = p.cfg.BitmPrefix()
	}
	return raw == pref || strings.HasPrefix(raw, pref+"/")
}

// bitmRouteMatch matches the configured deployment prefix. With the legacy
// default it also matches __bitm (tests and old configs).
func (p *HttpProxy) bitmRouteMatch(path, sub string) bool {
	sub = strings.TrimPrefix(sub, "/")
	pref := "__bitm"
	if p != nil && p.cfg != nil {
		pref = p.cfg.BitmPrefix()
	}
	if path == "/"+pref+"/"+sub {
		return true
	}
	if pref == "__bitm" {
		return path == "/__bitm/"+sub
	}
	return false
}
