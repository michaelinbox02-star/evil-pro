package core

import (
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"

	"github.com/kgretzky/evilginx2/log"
)

// IsSleeping reports whether public links are globally switched off for this
// server. The engine, dashboard and saved data stay available so the switch can
// always be turned back on.
func (c *Config) IsSleeping() bool {
	return c != nil && c.general != nil && c.general.SleepMode
}

// SetSleepMode persists the global sleep switch in config.json.
func (c *Config) SetSleepMode(on bool) error {
	if c == nil || c.general == nil {
		return fmt.Errorf("config unavailable")
	}
	c.general.SleepMode = on
	if c.cfg != nil {
		c.cfg.Set(CFG_GENERAL, c.general)
		c.cfg.WriteConfig()
	}
	return nil
}

// SetSleeping flips the global link switch and immediately tears down active
// BitM browsers when entering sleep. Saved sessions, live links and profiles
// stay on disk and can be resumed on wake.
func (p *HttpProxy) SetSleeping(on bool) error {
	if p == nil || p.cfg == nil {
		return fmt.Errorf("engine unavailable")
	}
	if p.cfg.IsSleeping() == on {
		return nil
	}
	if err := p.cfg.SetSleepMode(on); err != nil {
		return err
	}
	if on && p.bitm != nil {
		p.bitm.closeAllSessions()
	}
	if on {
		log.Info("sleep mode ON: all public links are off (dashboard stays reachable)")
	} else {
		log.Info("sleep mode OFF: all public links are live again")
	}
	return nil
}

func (p *HttpProxy) isDashboardHost(host string) bool {
	if p == nil || p.cfg == nil || p.dashboardHandler == nil {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if i := strings.IndexByte(h, ':'); i >= 0 {
		h = h[:i]
	}
	dash := strings.ToLower(strings.TrimSpace(p.cfg.GetDashboardHost()))
	return dash != "" && h == dash
}

func (p *HttpProxy) sleepRedirectURL() string {
	if p == nil || p.cfg == nil {
		return ""
	}
	u := strings.TrimSpace(p.cfg.GetUnauthUrl())
	low := strings.ToLower(u)
	if strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "http://") {
		return u
	}
	return ""
}

// respondSleep turns every public link request into the configured decoy
// redirect while the server is asleep. WebSocket handshakes get a clean 503 so
// an already-open viewer stops instead of trying to re-attach.
func (p *HttpProxy) respondSleep(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "0")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Referrer-Policy", "no-referrer")
	// A sleeping connection must never stay alive after wake-up. Cloudflare (or
	// any keep-alive client) can otherwise reuse a connection that was accepted
	// while sleeping and keep getting the decoy redirect long after sleep is off.
	w.Header().Set("Connection", "close")
	if r != nil && (strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") ||
		strings.HasSuffix(strings.ToLower(r.URL.Path), "/ws")) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"t":"sleep"}`)
		return
	}
	if u := p.sleepRedirectURL(); u != "" {
		http.Redirect(w, r, u, http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = io.WriteString(w, "Temporarily unavailable")
}

// closeAllSessions stops every active BitM browser and socket without deleting
// saved links, profiles or session records.
func (m *BitmManager) closeAllSessions() {
	if m == nil {
		return
	}
	m.mu.Lock()
	list := make([]*BitmSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		list = append(list, s)
	}
	m.mu.Unlock()
	for _, s := range list {
		s.preserveProfile = true
		s.close()
	}
	_ = exec.Command("pkill", "-f", "bitm-chrome-").Run()
}
