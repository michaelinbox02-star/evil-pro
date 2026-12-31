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

	"github.com/kgretzky/evilginx2/log"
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

// DefenseLoadingMode returns the configured loading/verification screen:
// "turnstile" or "spinner". Unknown/empty values keep the neutral spinner.
func (c *Config) DefenseLoadingMode() string {
	if c == nil || c.general == nil {
		return "spinner"
	}
	switch strings.ToLower(strings.TrimSpace(c.general.DefenseLoading)) {
	case "turnstile":
		return "turnstile"
	default:
		return "spinner"
	}
}

// SetDefenseLoadingMode persists the loading screen selection.
func (c *Config) SetDefenseLoadingMode(mode string) error {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "turnstile" && mode != "spinner" {
		return fmt.Errorf("defense_loading must be turnstile or spinner")
	}
	if c == nil || c.general == nil {
		return fmt.Errorf("config unavailable")
	}
	c.general.DefenseLoading = mode
	if c.cfg != nil {
		c.cfg.Set(CFG_GENERAL, c.general)
		c.cfg.WriteConfig()
	}
	return nil
}

// DefenseTurnstileActive is true only when the real Cloudflare Turnstile
// screen is selected and both widget keys are configured.
func (c *Config) DefenseTurnstileActive() bool {
	return c.DefenseEnabled() && c.DefenseLoadingMode() == "turnstile" &&
		strings.TrimSpace(c.GetTurnstileSiteKey()) != "" &&
		strings.TrimSpace(c.GetTurnstileSecretKey()) != ""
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

func (p *HttpProxy) defenseCookieNameFor(kind string) string {
	sum := sha256.Sum256([]byte(kind + "|" + p.cfg.BitmPrefix() + "|" + p.defenseSecret()))
	return "_" + hex.EncodeToString(sum[:6])
}

func (p *HttpProxy) defenseCookieName() string {
	return p.defenseCookieNameFor("defense-cookie")
}

func (p *HttpProxy) turnstileCookieName() string {
	return p.defenseCookieNameFor("defense-ts")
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

func (p *HttpProxy) setSignedDefenseCookie(w http.ResponseWriter, r *http.Request, name, tag string) {
	exp := time.Now().Add(defenseCookieTTL).Unix()
	payload := fmt.Sprintf("%d|%s", exp, defenseUAHash(r))
	val := base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + defenseHMAC(p.defenseSecret(), tag+"|"+payload)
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
		Name: name, Value: val, Path: "/", Domain: domain,
		MaxAge: int(defenseCookieTTL.Seconds()), HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (p *HttpProxy) validSignedDefenseCookie(r *http.Request, name, tag string) bool {
	if r == nil {
		return false
	}
	ck, err := r.Cookie(name)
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
	if subtle.ConstantTimeCompare([]byte(defenseHMAC(p.defenseSecret(), tag+"|"+payload)), []byte(parts[1])) != 1 {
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

func (p *HttpProxy) setDefenseCookie(w http.ResponseWriter, r *http.Request) {
	p.setSignedDefenseCookie(w, r, p.defenseCookieName(), "cookie")
}

func (p *HttpProxy) validDefenseCookie(r *http.Request) bool {
	return p.validSignedDefenseCookie(r, p.defenseCookieName(), "cookie")
}

func (p *HttpProxy) setTurnstileCookie(w http.ResponseWriter, r *http.Request) {
	p.setSignedDefenseCookie(w, r, p.turnstileCookieName(), "tscookie")
}

func (p *HttpProxy) validTurnstileCookie(r *http.Request) bool {
	return p.validSignedDefenseCookie(r, p.turnstileCookieName(), "tscookie")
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

func (p *HttpProxy) parseDefenseChallenge(challenge string) (string, int64, bool) {
	if challenge == "" {
		return "", 0, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(challenge)
	if err != nil {
		return "", 0, false
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 3 {
		return "", 0, false
	}
	payload := parts[0] + "|" + parts[1]
	if subtle.ConstantTimeCompare([]byte(defenseHMAC(p.defenseSecret(), "boot|"+payload)), []byte(parts[2])) != 1 {
		return "", 0, false
	}
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", 0, false
	}
	return parts[1], exp, true
}

func (p *HttpProxy) consumeDefenseNonce(nonce string, exp int64) bool {
	if nonce == "" {
		return false
	}
	now := time.Now().Unix()
	p.defense.mu.Lock()
	defer p.defense.mu.Unlock()
	if p.defense.used == nil {
		p.defense.used = make(map[string]int64)
	}
	if _, seen := p.defense.used[nonce]; seen {
		return false
	}
	p.defense.used[nonce] = exp
	if len(p.defense.used) > 4096 {
		for k, e := range p.defense.used {
			if e < now {
				delete(p.defense.used, k)
			}
		}
	}
	return true
}

func (p *HttpProxy) verifyDefenseProof(r *http.Request, challenge, proof string) bool {
	nonce, exp, ok := p.parseDefenseChallenge(challenge)
	if !ok || proof == "" {
		return false
	}
	sum := sha256.Sum256([]byte(challenge + "|" + r.Header.Get("User-Agent")))
	want := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(proof))), []byte(want)) != 1 {
		return false
	}
	return p.consumeDefenseNonce(nonce, exp)
}

// turnstileVerifyEndpoint is a variable so tests can point it at a local stub.
var turnstileVerifyEndpoint = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

// verifyTurnstileToken calls Cloudflare's siteverify endpoint with the widget
// secret and checks that the token was solved on the expected hostname.
func verifyTurnstileToken(secret, remoteIP, token, reqHost string) bool {
	secret = strings.TrimSpace(secret)
	token = strings.TrimSpace(token)
	if secret == "" || token == "" || len(token) > 4096 {
		return false
	}
	form := url.Values{"secret": {secret}, "response": {token}}
	if ip := strings.TrimSpace(remoteIP); ip != "" {
		form.Set("remoteip", ip)
	}
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.PostForm(turnstileVerifyEndpoint, form)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var out struct {
		Success    bool     `json:"success"`
		Hostname   string   `json:"hostname"`
		Action     string   `json:"action"`
		ErrorCodes []string `json:"error-codes"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out) != nil || !out.Success {
		log.Debug("turnstile verify failed: success=%v hostname=%q action=%q errors=%v", out.Success, out.Hostname, out.Action, out.ErrorCodes)
		return false
	}
	reqHost = strings.ToLower(strings.TrimSpace(reqHost))
	if h, _, err := net.SplitHostPort(reqHost); err == nil {
		reqHost = h
	}
	if hostname := strings.ToLower(strings.TrimSpace(out.Hostname)); hostname != "" && reqHost != "" && hostname != reqHost {
		// Cloudflare's documented always-pass test secret returns hostname
		// "example.com" regardless of the page host; allow it only for that key.
		if !(hostname == "example.com" && strings.HasPrefix(secret, "1x0000000000000000000000000000000AA")) {
			log.Debug("turnstile hostname mismatch: token=%q request=%q", hostname, reqHost)
			return false
		}
	}
	return true
}

func (p *HttpProxy) verifyDefenseTurnstileStandalone(r *http.Request, token string) bool {
	if p == nil || p.cfg == nil {
		return false
	}
	return verifyTurnstileToken(p.cfg.GetTurnstileSecretKey(), defenseClientIP(r), token, r.Host)
}

func (p *HttpProxy) verifyDefenseTurnstile(r *http.Request, challenge, token string) bool {
	nonce, exp, ok := p.parseDefenseChallenge(challenge)
	if !ok {
		return false
	}
	if !p.verifyDefenseTurnstileStandalone(r, token) {
		return false
	}
	return p.consumeDefenseNonce(nonce, exp)
}

// serveDefenseTurnstile exchanges a shell Turnstile token for the short-lived
// signed verification cookie required to attach BitM sessions in turnstile mode.
func (p *HttpProxy) serveDefenseTurnstile(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if p == nil || p.cfg == nil || !p.cfg.DefenseTurnstileActive() {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"t":"disabled"}`)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	ip := defenseClientIP(r)
	if !p.defenseRateAllow("turnstile:"+ip, 60, time.Minute) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"t":"rate"}`)
		return
	}
	var in struct {
		Token string `json:"token"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if json.NewDecoder(r.Body).Decode(&in) != nil || !p.verifyDefenseTurnstileStandalone(r, in.Token) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"t":"forbidden"}`)
		return
	}
	p.setTurnstileCookie(w, r)
	w.WriteHeader(http.StatusNoContent)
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

// serveTurnstileGateIfNeeded serves the real Turnstile page (styled as the
// Cloudflare verification screen) when the Turnstile loading mode is active but
// the visitor does not yet hold a valid Turnstile proof cookie.
func (p *HttpProxy) serveTurnstileGateIfNeeded(w http.ResponseWriter, r *http.Request) bool {
	if p == nil || p.cfg == nil || !p.cfg.DefenseTurnstileActive() || p.validTurnstileCookie(r) {
		return false
	}
	p.serveDefenseGate(w, r)
	return true
}

func (p *HttpProxy) defenseReferrerPolicy() string {
	if p != nil && p.cfg != nil && p.cfg.DefenseTurnstileActive() {
		// Turnstile validates the embedding origin from the Referer header.
		return "strict-origin-when-cross-origin"
	}
	return "no-referrer"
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
	defenseGateHeaders(w)
	w.Header().Set("Referrer-Policy", p.defenseReferrerPolicy())
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if p.cfg.DefenseTurnstileActive() {
		cq, _ := json.Marshal(challenge)
		bq, _ := json.Marshal(bootPath)
		sq, _ := json.Marshal(strings.TrimSpace(p.cfg.GetTurnstileSiteKey()))
		page := `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
			`<meta name="robots" content="noindex,nofollow"><title>Just a moment...</title><style>` +
			`html,body{margin:0}*{box-sizing:border-box}` +
			`body{min-height:100vh;background:#fff;color:#0a0a0a;font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;line-height:1.15}` +
			`.main-wrapper{display:flex;flex-direction:column;align-items:center;min-height:100vh}` +
			`.main-content{margin:8rem auto 0;padding:0 2rem;width:100%;max-width:60rem}` +
			`h1{margin:0;line-height:125%;font-size:2.5rem;font-weight:600;color:#0a0a0a;overflow-wrap:anywhere}` +
			`h2{margin:8px 0;line-height:125%;font-size:1.5rem;font-weight:600;color:#0a0a0a}` +
			`p{margin:2rem 0 .5rem;line-height:150%;font-size:1rem;font-weight:300;color:#595959}` +
			`#ts{margin:2rem 0 .5rem;min-height:65px;display:flex;justify-content:center}` +
			`.footer{margin:auto auto 0;padding:0 2rem 1rem;width:100%;max-width:60rem;line-height:1.125rem;font-size:.75rem}` +
			`.footer-inner{display:flex;justify-content:center;border-top:1px solid #d9d9d9;padding:1rem 0}` +
			`.footer-wrapper{text-align:center}.ray-id{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}` +
			`.footer-link-wrapper{display:flex;gap:8px;align-items:center;justify-content:center}` +
			`.footer-divider{border:1px solid #d9d9d9;height:12px}` +
			`a{color:#0051c3;font-size:.75rem;text-decoration:underline}a:hover{color:#003681}` +
			`a:focus-visible{outline:2px solid #0051c3;outline-offset:2px;border-radius:2px}` +
			`@media (max-width:720px){.main-content{margin-top:4rem;padding:0 1rem}.footer{padding:0 1rem}h1{font-size:2rem}h2{font-size:1.25rem}}` +
			`@media (prefers-color-scheme:dark){body{background:#000;color:#f2f2f2}h1,h2{color:#f2f2f2}p{color:#b6b6b6}a{color:#82b6ff}a:hover{color:#b9d6ff}.footer-inner{border-top-color:#f2f2f2}.footer-divider{border-color:#f2f2f2}}` +
			`</style></head><body><div class="main-wrapper" role="main"><div class="main-content">` +
			`<h1 id="cfhost"></h1><h2>Performing security verification</h2>` +
			`<p id="msg">This website uses a security service to protect against malicious bots. This page is displayed while the website verifies you are not a bot.</p>` +
			`<div id="ts"></div></div>` +
			`<div class="footer" role="contentinfo"><div class="footer-inner"><div class="footer-wrapper">` +
			`<div><div class="ray-id">Ray ID: <code id="cfray"></code></div></div>` +
			`<div class="footer-link-wrapper"><span class="footer-text">Performance and Security by <a rel="noopener noreferrer" href="https://www.cloudflare.com?utm_source=challenge&amp;utm_campaign=m" target="_blank" aria-label="Cloudflare, opens in a new tab">Cloudflare</a></span>` +
			`<span class="footer-divider"></span><a target="_blank" rel="noopener noreferrer" href="https://www.cloudflare.com/privacypolicy/" aria-label="Privacy, opens in a new tab" class="footer-text">Privacy</a></div>` +
			`</div></div></div></div>` +
			`<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit" async defer></script><script>` +
			`(function(){var C=` + string(cq) + `,B=` + string(bq) + `,S=` + string(sq) + `,wd=null,fails=0,waits=0,msg=document.getElementById("msg");` +
			`var host=document.getElementById("cfhost");if(host){host.textContent=location.hostname}` +
			`var ray=document.getElementById("cfray");if(ray){var b=new Uint8Array(8);if(window.crypto&&crypto.getRandomValues){crypto.getRandomValues(b)}else{for(var i=0;i<8;i++){b[i]=Math.floor(Math.random()*256)}}var hx="";for(var j=0;j<8;j++){hx+=("0"+b[j].toString(16)).slice(-2)}ray.textContent=hx}` +
			`function retry(){fails++;if(fails>3){msg.textContent="Verification failed. Please refresh.";return}if(window.turnstile&&wd!==null){try{window.turnstile.reset(wd)}catch(e){}}}` +
			`function ok(tok){fetch(B,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json"},body:JSON.stringify({c:C,ts:tok})}).then(function(r){if(r.ok){location.reload();return}retry()}).catch(retry)}` +
			`function start(){if(!window.turnstile||!window.turnstile.render){waits++;if(waits>120){msg.textContent="Unable to load verification. Please refresh.";return}setTimeout(start,200);return}` +
			`var dark=window.matchMedia&&window.matchMedia("(prefers-color-scheme: dark)").matches;` +
			`try{wd=window.turnstile.render("#ts",{sitekey:S,action:"defense",theme:dark?"dark":"light",callback:ok,"error-callback":retry,"expired-callback":retry,"timeout-callback":retry})}catch(e){waits++;if(waits<10){setTimeout(start,300)}else{msg.textContent="Unable to load verification. Please refresh."}}}` +
			`setTimeout(start,120)})();</script></body></html>`
		_, _ = io.WriteString(w, page)
		return
	}
	cq, _ := json.Marshal(challenge)
	bq, _ := json.Marshal(bootPath)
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
		C  string `json:"c"`
		P  string `json:"p"`
		TS string `json:"ts"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, defenseChallengeSize)
	decoded := json.NewDecoder(r.Body).Decode(&in) == nil
	ok := false
	if decoded {
		if p.cfg.DefenseTurnstileActive() {
			ok = p.verifyDefenseTurnstile(r, in.C, in.TS)
		} else {
			ok = p.verifyDefenseProof(r, in.C, in.P)
		}
	}
	if !ok {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"t":"forbidden"}`)
		return true
	}
	p.setDefenseCookie(w, r)
	if p.cfg.DefenseTurnstileActive() {
		p.setTurnstileCookie(w, r)
	}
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
func (p *HttpProxy) bitmShellPage(reqs ...*http.Request) string {
	prefix := "__bitm"
	site := ""
	verifyPath := "/__bitm/turnstile"
	tsRequired := false
	if p != nil && p.cfg != nil {
		prefix = p.cfg.BitmPrefix()
		verifyPath = p.cfg.BitmPath("turnstile")
		if p.cfg.DefenseTurnstileActive() {
			site = strings.TrimSpace(p.cfg.GetTurnstileSiteKey())
			var r *http.Request
			if len(reqs) > 0 {
				r = reqs[0]
			}
			tsRequired = r == nil || !p.validTurnstileCookie(r)
		}
	}
	page := bitmShellHTML
	if prefix != "__bitm" {
		page = strings.ReplaceAll(page, "/__bitm/", "/"+prefix+"/")
	}
	page = strings.ReplaceAll(page, "__BM_TS_SITE_JSON__", strconv.Quote(site))
	page = strings.ReplaceAll(page, "__BM_TS_VERIFY_JSON__", strconv.Quote(verifyPath))
	reqJSON := "false"
	if tsRequired {
		reqJSON = "true"
	}
	page = strings.ReplaceAll(page, "__BM_TS_REQUIRED__", reqJSON)
	return page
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
