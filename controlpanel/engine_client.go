package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// engineDialCache remembers the last working endpoint IP for a host:port so
// routine panel calls do not re-probe unreachable anycast addresses each time.
var engineDialCache sync.Map

// engineBase returns the base URL of a profile's engine API.
func (a *App) engineBase(p *Profile) string {
	if base := strings.TrimRight(p.EngineURL, "/"); base != "" {
		return base
	}
	return "http://" + net.JoinHostPort(p.Host, "5000")
}

var engineCloudflareNets = func() []*net.IPNet {
	cidrs := []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

func isEngineCloudflareIP(ip net.IP) bool {
	for _, n := range engineCloudflareNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// engineDialContext resolves the engine host, and when it resolves to
// Cloudflare addresses it races a small set of reachable Cloudflare edge IPs.
// Some local networks/VPNs cannot route specific Cloudflare anycast IPs (for
// example the .0 addresses Cloudflare DNS may return), which otherwise makes
// the panel time out opening the same-proxied panel hostname.
func engineDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if net.ParseIP(host) != nil {
		return (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, network, addr)
	}
	dialKey := net.JoinHostPort(host, port)
	if v, ok := engineDialCache.Load(dialKey); ok {
		if ip, _ := v.(string); ip != "" {
			if c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip, port)); err == nil {
				return c, nil
			}
			engineDialCache.Delete(dialKey)
		}
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	ips, _ := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	cancel()
	var candidates []string
	seen := map[string]bool{}
	cfHosted := false
	for _, ip := range ips {
		if isEngineCloudflareIP(ip.IP) {
			cfHosted = true
		}
		s := ip.IP.String()
		if !seen[s] {
			seen[s] = true
			candidates = append(candidates, s)
		}
	}
	if cfHosted || len(candidates) == 0 {
		for _, s := range []string{"104.16.0.1", "104.16.132.229", "104.18.32.1", "104.21.6.131", "172.67.154.220", "188.114.96.5", "188.114.97.5"} {
			if !seen[s] {
				seen[s] = true
				candidates = append(candidates, s)
			}
		}
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no address for %s", host)
	}
	type dialRes struct {
		c   net.Conn
		ip  string
		err error
	}
	ch := make(chan dialRes)
	done := make(chan struct{})
	defer close(done)
	for _, ip := range candidates {
		go func(ip string) {
			c, err := (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip, port))
			if err != nil {
				select {
				case ch <- dialRes{err: err}:
				case <-done:
				}
				return
			}
			select {
			case ch <- dialRes{c: c, ip: ip}:
			case <-done:
				_ = c.Close()
			}
		}(ip)
	}
	var lastErr error
	for i := 0; i < len(candidates); i++ {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case r := <-ch:
			if r.c != nil {
				if r.ip != "" {
					engineDialCache.Store(dialKey, r.ip)
				}
				return r.c, nil
			}
			lastErr = r.err
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("dial %s failed", host)
	}
	return nil, lastErr
}

func newEngineHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DialContext:       engineDialContext,
			ForceAttemptHTTP2: true,
		},
	}
}

// engineCall performs a server-side call against the engine API of a profile,
// using the same credentials and TLS tolerance as the request proxy. This is what
// lets the panel build the front Worker from engine state without a browser hop.
func (a *App) engineCall(p *Profile, method, path string, body interface{}, out interface{}) (int, error) {
	var payload []byte
	if body != nil {
		payload, _ = json.Marshal(body)
	}
	client := newEngineHTTPClient(60 * time.Second)
	do := func(pr *Profile) (*http.Response, error) {
		req, err := http.NewRequest(method, a.engineBase(pr)+"/api/v1/"+path, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if pr.DashboardUser != "" || pr.DashboardPass != "" {
			req.SetBasicAuth(pr.DashboardUser, pr.DashboardPass)
		}
		return client.Do(req)
	}

	resp, err := do(p)
	if err != nil {
		return 0, err
	}
	// A 401 usually means the stored credentials are stale (adopted server).
	if resp.StatusCode == http.StatusUnauthorized {
		_ = resp.Body.Close()
		a.syncCredsFromServer(p)
		if np := a.store.Get(p.ID); np != nil {
			p = np
			resp, err = do(p)
			if err != nil {
				return 0, err
			}
		}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if out != nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, out)
	}
	return resp.StatusCode, nil
}

// engineRedirect is the subset of the engine's redirect DTO the front needs.
type engineRedirect struct {
	ID        int    `json:"id"`
	Subdomain string `json:"subdomain"`
	Host      string `json:"host"`
	TargetURL string `json:"target_url"`
	FrontOn   bool   `json:"front_on"`
	FrontURL  string `json:"front_url"`
	// FrontWorker is the engine's effective workers.dev label for this page.
	FrontWorker string `json:"front_worker"`
	Turnstile   bool   `json:"turnstile"`
}

func (a *App) engineRedirects(p *Profile) ([]engineRedirect, error) {
	var out struct {
		Redirects []engineRedirect `json:"redirects"`
	}
	code, err := a.engineCall(p, "GET", "redirects", nil, &out)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, err
	}
	return out.Redirects, nil
}
