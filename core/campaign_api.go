package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var campaignSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

func (ds *DashboardServer) campaignDTO(cp *Campaign) map[string]interface{} {
	if cp == nil {
		return nil
	}
	out := map[string]interface{}{
		"slug":              cp.Slug,
		"name":              cp.Name,
		"enabled":           cp.Enabled,
		"providers":         cp.Providers,
		"provider_order":    cp.ProviderOrder,
		"domain_map":        cp.DomainMap,
		"mx_lookup":         cp.MXLookup,
		"fallback_template": cp.FallbackTemplate,
		"fallback_brand":    cp.FallbackBrand,
		"fallback_title":    cp.FallbackTitle,
		"fallback_subtitle": cp.FallbackSubtitle,
		"fallback_accent":   cp.FallbackAccent,
		"fallback_logo":     cp.FallbackLogo,
		"fallback_button":   cp.FallbackButton,
		"fallback_messages": cp.FallbackMessages,
		"expire_days":       cp.ExpireDays,
	}
	return out
}

func (ds *DashboardServer) handleCampaigns(w http.ResponseWriter, r *http.Request) {
	out := []map[string]interface{}{}
	for _, cp := range ds.cfg.GetCampaigns() {
		out = append(out, ds.campaignDTO(cp))
	}
	base := strings.ToLower(strings.TrimSpace(ds.cfg.GetBaseDomain()))
	writeJSON(w, 200, map[string]interface{}{
		"campaigns": out,
		"host":      "go." + base,
		"base_url":  "https://go." + base + "/c/",
	})
}

func (ds *DashboardServer) handleCampaignSave(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	var payload struct {
		Slug             string                      `json:"slug"`
		Name             string                      `json:"name"`
		Enabled          *bool                       `json:"enabled"`
		Providers        map[string]CampaignProvider `json:"providers"`
		ProviderOrder    []string                    `json:"provider_order"`
		DomainMap        map[string]string           `json:"domain_map"`
		MXLookup         bool                        `json:"mx_lookup"`
		FallbackTemplate string                      `json:"fallback_template"`
		FallbackBrand    string                      `json:"fallback_brand"`
		FallbackTitle    string                      `json:"fallback_title"`
		FallbackSubtitle string                      `json:"fallback_subtitle"`
		FallbackAccent   string                      `json:"fallback_accent"`
		FallbackLogo     string                      `json:"fallback_logo"`
		FallbackButton   string                      `json:"fallback_button"`
		FallbackMessages []string                    `json:"fallback_messages"`
		ExpireDays       int                         `json:"expire_days"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&payload); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	slug := strings.ToLower(strings.TrimSpace(payload.Slug))
	if !campaignSlugRe.MatchString(slug) {
		jsonErr(w, 400, "slug must be lowercase letters, digits and hyphens (max 64 chars)")
		return
	}
	if len(payload.Providers) == 0 {
		jsonErr(w, 400, "at least one provider is required")
		return
	}
	for key, pv := range payload.Providers {
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "" {
			jsonErr(w, 400, "provider key cannot be empty")
			return
		}
		u, err := url.Parse(strings.TrimSpace(pv.URL))
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			jsonErr(w, 400, fmt.Sprintf("provider %q needs an absolute http(s) URL", key))
			return
		}
	}
	old := ds.cfg.GetCampaign(slug)
	enabled := true
	if payload.Enabled != nil {
		enabled = *payload.Enabled
	} else if old != nil {
		enabled = old.Enabled
	}
	cleanProviders := map[string]CampaignProvider{}
	for key, pv := range payload.Providers {
		key = strings.ToLower(strings.TrimSpace(key))
		cleanProviders[key] = CampaignProvider{Label: strings.TrimSpace(pv.Label), URL: strings.TrimSpace(pv.URL)}
	}
	cleanDomains := map[string]string{}
	for dom, prov := range payload.DomainMap {
		dom = strings.ToLower(strings.TrimSpace(dom))
		prov = strings.ToLower(strings.TrimSpace(prov))
		if dom != "" && prov != "" {
			cleanDomains[dom] = prov
		}
	}
	tpl := strings.TrimSpace(payload.FallbackTemplate)
	if tpl == "" {
		tpl = "provider-router"
	}
	if _, fallbackHTML, err := GetRedirectTemplate(tpl); err != nil {
		jsonErr(w, 400, "unknown fallback template: "+tpl)
		return
	} else if !strings.Contains(fallbackHTML, "__PROVIDERS__") {
		jsonErr(w, 400, "fallback template must include the __PROVIDERS__ slot")
		return
	}
	name := strings.TrimSpace(payload.Name)
	if name == "" {
		name = slug
	}
	cp := &Campaign{
		Slug: slug, Name: name, Enabled: enabled,
		Providers: cleanProviders, ProviderOrder: payload.ProviderOrder,
		DomainMap: cleanDomains, MXLookup: payload.MXLookup,
		FallbackTemplate: tpl, FallbackBrand: payload.FallbackBrand,
		FallbackTitle: payload.FallbackTitle, FallbackSubtitle: payload.FallbackSubtitle,
		FallbackAccent: payload.FallbackAccent, FallbackLogo: payload.FallbackLogo,
		FallbackButton: payload.FallbackButton, FallbackMessages: payload.FallbackMessages,
		ExpireDays: payload.ExpireDays,
	}
	if err := ds.cfg.SetCampaign(cp); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]interface{}{"status": "saved", "campaign": ds.campaignDTO(cp)})
}

func (ds *DashboardServer) handleCampaignDelete(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	slug := strings.ToLower(strings.TrimSpace(r.PathValue("slug")))
	if !ds.cfg.DeleteCampaign(slug) {
		jsonErr(w, 404, "campaign not found")
		return
	}
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (ds *DashboardServer) campaignURL(cp *Campaign, token string) string {
	if ds.hp != nil {
		return ds.hp.campaignLinkURL(cp, token)
	}
	base := strings.ToLower(strings.TrimSpace(ds.cfg.GetBaseDomain()))
	host := "go." + base
	u := "https://" + host + "/c/" + url.PathEscape(cp.Slug)
	if token != "" {
		u += "?t=" + url.QueryEscape(token)
	}
	return u
}

func (ds *DashboardServer) handleCampaignLink(w http.ResponseWriter, r *http.Request) {
	slug := strings.ToLower(strings.TrimSpace(r.PathValue("slug")))
	cp := ds.cfg.GetCampaign(slug)
	if cp == nil {
		jsonErr(w, 404, "campaign not found")
		return
	}
	var in struct {
		Email  string   `json:"email"`
		Emails []string `json:"emails"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&in); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	secret := ds.cfg.GetCampaignSecret()
	now := time.Now()
	if len(in.Emails) > 0 {
		if len(in.Emails) > 5000 {
			jsonErr(w, 400, "too many emails (max 5000)")
			return
		}
		links := make([]map[string]interface{}, 0, len(in.Emails))
		for _, email := range in.Emails {
			tok, exp, err := EncodeCampaignToken(secret, cp, email, now)
			if err != nil {
				links = append(links, map[string]interface{}{"email": email, "error": err.Error()})
				continue
			}
			links = append(links, map[string]interface{}{
				"email": email, "token": tok, "url": ds.campaignURL(cp, tok), "expires_at": exp,
			})
		}
		writeJSON(w, 200, map[string]interface{}{"campaign": cp.Slug, "links": links})
		return
	}
	if strings.TrimSpace(in.Email) == "" {
		writeJSON(w, 200, map[string]interface{}{
			"campaign": cp.Slug, "email": "", "token": "", "url": ds.campaignURL(cp, ""),
		})
		return
	}
	tok, exp, err := EncodeCampaignToken(secret, cp, in.Email, now)
	if err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]interface{}{
		"campaign": cp.Slug, "email": strings.ToLower(strings.TrimSpace(in.Email)),
		"token": tok, "url": ds.campaignURL(cp, tok), "expires_at": exp,
	})
}
