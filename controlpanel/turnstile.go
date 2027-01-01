package main

import (
	"encoding/json"
	"net/http"
	"strings"
)

// handleTurnstileSave stores the widget keys in the engine and, when a
// Cloudflare token is configured, adds every live host of this server to the
// widget's allowed domains through the Cloudflare API.
func (a *App) handleTurnstileSave(w http.ResponseWriter, r *http.Request) {
	p := a.store.Get(r.PathValue("id"))
	if p == nil {
		jsonErr(w, 404, "profile not found")
		return
	}
	var in struct {
		SiteKey   string `json:"site_key"`
		SecretKey string `json:"secret_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	in.SiteKey = strings.TrimSpace(in.SiteKey)
	in.SecretKey = strings.TrimSpace(in.SecretKey)
	code, err := a.engineCall(p, "POST", "config/turnstile", map[string]string{
		"site_key": in.SiteKey, "secret_key": in.SecretKey,
	}, nil)
	if err != nil {
		jsonErr(w, 502, "engine unreachable: "+err.Error())
		return
	}
	if code != 200 {
		jsonErr(w, 502, "engine returned HTTP "+itoa(code))
		return
	}
	out := map[string]interface{}{"status": "saved", "hosts_added": []string{}}
	if in.SiteKey == "" || p.CFToken == "" || p.Domain == "" {
		writeJSON(w, 200, out)
		return
	}
	acct, err := cfAccountIDFromZone(p.CFToken, p.Domain)
	if err != nil {
		out["warning"] = err.Error()
		writeJSON(w, 200, out)
		return
	}
	hosts := map[string]bool{
		strings.ToLower(strings.TrimSpace(p.Domain)): true,
	}
	for _, h := range []string{"go", "login", "bitm", "www"} {
		hosts[h+"."+strings.ToLower(p.Domain)] = true
	}
	if sub := strings.TrimSpace(p.DashboardSub); sub != "" {
		hosts[sub+"."+strings.ToLower(p.Domain)] = true
	}
	var ph struct {
		Phishlets []struct {
			Hosts []string `json:"hosts"`
		} `json:"phishlets"`
	}
	if code, err := a.engineCall(p, "GET", "phishlets", nil, &ph); err == nil && code == 200 {
		for _, pl := range ph.Phishlets {
			for _, h := range pl.Hosts {
				if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
					hosts[h] = true
				}
			}
		}
	}
	added, warned := []string{}, []string{}
	for h := range hosts {
		if changed, err := cfAllowTurnstileHost(p.CFToken, acct, in.SiteKey, h); err != nil {
			warned = append(warned, h+": "+err.Error())
		} else if changed {
			added = append(added, h)
		}
	}
	if len(added) > 0 {
		out["hosts_added"] = added
	}
	if len(warned) > 0 {
		out["warning"] = strings.Join(warned, "; ")
	}
	writeJSON(w, 200, out)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
