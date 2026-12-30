package core

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var campaignSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
var campaignProviderKeyRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

func campaignOrderedProviderKeys(cp *Campaign) []string {
	if cp == nil {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(cp.Providers))
	for _, k := range cp.ProviderOrder {
		k = strings.ToLower(strings.TrimSpace(k))
		if _, ok := cp.Providers[k]; ok && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	rest := make([]string, 0, len(cp.Providers))
	for k := range cp.Providers {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	return append(out, rest...)
}

func campaignDynamicCommonDTO(cp *Campaign) []map[string]interface{} {
	out := []map[string]interface{}{}
	if cp != nil && len(cp.DynamicCommon) > 0 {
		for _, p := range cp.DynamicCommon {
			if p.Hidden {
				continue
			}
			out = append(out, map[string]interface{}{"label": p.Label, "url": p.URL, "icon": p.Icon})
		}
		return out
	}
	for _, p := range campaignCommonProviders {
		out = append(out, map[string]interface{}{"label": p.Label, "url": p.URL})
	}
	return out
}

func (ds *DashboardServer) campaignDTO(cp *Campaign) map[string]interface{} {
	if cp == nil {
		return nil
	}
	base := strings.ToLower(strings.TrimSpace(ds.cfg.GetBaseDomain()))
	fb := campaignFallbackViewFor(cp, base)
	linkBase := campaignLinkBase(cp, base)
	bgURL := ""
	if fb.BgFile != "" {
		host := campaignHost(cp, base)
		bgURL = "https://" + host + "/c/" + url.PathEscape(cp.Slug) + "/bg?v=" + campaignBgHash(fb.BgFile)
	}
	out := map[string]interface{}{
		"slug":                       cp.Slug,
		"name":                       cp.Name,
		"enabled":                    cp.Enabled,
		"providers":                  cp.Providers,
		"provider_order":             campaignOrderedProviderKeys(cp),
		"domain_map":                 cp.DomainMap,
		"mx_lookup":                  cp.MXLookup,
		"host":                       cp.Host,
		"effective_host":             fb.Host,
		"fallback_url":               linkBase,
		"sender_url":                 linkBase + "?login_hint={email}",
		"fallback_template":          cp.FallbackTemplate,
		"fallback_theme":             fb.Theme,
		"fallback_brand":             fb.Brand,
		"fallback_title":             fb.Title,
		"fallback_page_title":        fb.PageTitle,
		"fallback_subtitle":          fb.Subtitle,
		"fallback_accent":            fb.Accent,
		"fallback_logo":              fb.Logo,
		"fallback_button":            fb.Button,
		"fallback_top_note":          fb.TopNote,
		"fallback_file_type":         fb.FileType,
		"fallback_file_name":         fb.FileName,
		"fallback_file_meta":         fb.FileMeta,
		"fallback_shared_by":         fb.SharedBy,
		"fallback_email_label":       fb.EmailLabel,
		"fallback_email_placeholder": fb.EmailPlaceholder,
		"fallback_provider_label":    fb.ProviderLabel,
		"fallback_form_note":         fb.FormNote,
		"fallback_footer":            fb.Footer,
		"fallback_css":               fb.CSS,
		"fallback_bg_file":           fb.BgFile,
		"fallback_bg_url":            bgURL,
		"fallback_bg_blur":           fb.Blur,
		"fallback_bg_dim":            fb.Dim,
		"fallback_messages":          cp.FallbackMessages,
		"dynamic_capture":            cp.DynamicCapture,
		"dynamic_title":              fb.DynamicTitle,
		"dynamic_subtitle":           fb.DynamicSubtitle,
		"dynamic_link_label":         fb.DynamicLinkLabel,
		"dynamic_link_placeholder":   fb.DynamicLinkPlaceholder,
		"dynamic_button":             fb.DynamicButton,
		"dynamic_common":             campaignDynamicCommonDTO(cp),
		"expire_days":                cp.ExpireDays,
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

func clampStr(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		s = s[:max]
	}
	return s
}

func (ds *DashboardServer) handleCampaignSave(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	var payload struct {
		Slug                     string                      `json:"slug"`
		Name                     string                      `json:"name"`
		Enabled                  *bool                       `json:"enabled"`
		Providers                map[string]CampaignProvider `json:"providers"`
		ProviderOrder            []string                    `json:"provider_order"`
		DomainMap                map[string]string           `json:"domain_map"`
		MXLookup                 bool                        `json:"mx_lookup"`
		Host                     string                      `json:"host"`
		FallbackTemplate         string                      `json:"fallback_template"`
		FallbackTheme            string                      `json:"fallback_theme"`
		FallbackBrand            string                      `json:"fallback_brand"`
		FallbackTitle            string                      `json:"fallback_title"`
		FallbackPageTitle        string                      `json:"fallback_page_title"`
		FallbackSubtitle         string                      `json:"fallback_subtitle"`
		FallbackAccent           string                      `json:"fallback_accent"`
		FallbackLogo             string                      `json:"fallback_logo"`
		FallbackButton           string                      `json:"fallback_button"`
		FallbackTopNote          string                      `json:"fallback_top_note"`
		FallbackFileType         string                      `json:"fallback_file_type"`
		FallbackFileName         string                      `json:"fallback_file_name"`
		FallbackFileMeta         string                      `json:"fallback_file_meta"`
		FallbackSharedBy         string                      `json:"fallback_shared_by"`
		FallbackEmailLabel       string                      `json:"fallback_email_label"`
		FallbackEmailPlaceholder string                      `json:"fallback_email_placeholder"`
		FallbackProviderLabel    string                      `json:"fallback_provider_label"`
		FallbackFormNote         string                      `json:"fallback_form_note"`
		FallbackFooter           string                      `json:"fallback_footer"`
		FallbackCSS              string                      `json:"fallback_css"`
		FallbackBgFile           string                      `json:"fallback_bg_file"`
		FallbackBgBlur           int                         `json:"fallback_bg_blur"`
		FallbackBgDim            int                         `json:"fallback_bg_dim"`
		FallbackMessages         []string                    `json:"fallback_messages"`
		DynamicCapture           bool                        `json:"dynamic_capture"`
		DynamicTitle             string                      `json:"dynamic_title"`
		DynamicSubtitle          string                      `json:"dynamic_subtitle"`
		DynamicLinkLabel         string                      `json:"dynamic_link_label"`
		DynamicLinkPlaceholder   string                      `json:"dynamic_link_placeholder"`
		DynamicButton            string                      `json:"dynamic_button"`
		DynamicCommon            []CampaignProvider          `json:"dynamic_common"`
		ExpireDays               int                         `json:"expire_days"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&payload); err != nil {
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
		lk := strings.ToLower(strings.TrimSpace(key))
		if !campaignProviderKeyRe.MatchString(lk) {
			jsonErr(w, 400, fmt.Sprintf("invalid provider key %q", key))
			return
		}
		u, err := url.Parse(strings.TrimSpace(pv.URL))
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			jsonErr(w, 400, fmt.Sprintf("provider %q needs an absolute http(s) URL", lk))
			return
		}
	}
	base := strings.ToLower(strings.TrimSpace(ds.cfg.GetBaseDomain()))
	host, err := normalizeCampaignHost(payload.Host, base)
	if err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	if host != "" {
		if dash := strings.ToLower(strings.TrimSpace(ds.cfg.GetDashboardHost())); dash != "" && host == dash {
			jsonErr(w, 400, "fallback subdomain conflicts with the dashboard host")
			return
		}
		for _, l := range ds.cfg.GetLures() {
			if l != nil && strings.EqualFold(strings.TrimSpace(l.Hostname), host) {
				jsonErr(w, 400, "fallback subdomain conflicts with an existing lure hostname")
				return
			}
		}
		for _, other := range ds.cfg.GetCampaigns() {
			if other != nil && !strings.EqualFold(other.Slug, slug) && strings.EqualFold(strings.TrimSpace(other.Host), host) {
				jsonErr(w, 400, "fallback subdomain is already used by another campaign")
				return
			}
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
		lk := strings.ToLower(strings.TrimSpace(key))
		cleanProviders[lk] = CampaignProvider{
			Label:  clampStr(pv.Label, 80),
			URL:    strings.TrimSpace(pv.URL),
			Icon:   clampStr(pv.Icon, 512),
			Hidden: pv.Hidden,
		}
	}
	order := make([]string, 0, len(cleanProviders))
	seen := map[string]bool{}
	for _, k := range payload.ProviderOrder {
		k = strings.ToLower(strings.TrimSpace(k))
		if _, ok := cleanProviders[k]; ok && !seen[k] {
			seen[k] = true
			order = append(order, k)
		}
	}
	rest := make([]string, 0, len(cleanProviders))
	for k := range cleanProviders {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	order = append(order, rest...)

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
	name := clampStr(payload.Name, 120)
	if name == "" {
		name = slug
	}
	css := payload.FallbackCSS
	if len(css) > 32768 {
		jsonErr(w, 400, "custom CSS is too large (max 32 KB)")
		return
	}
	bgFile := strings.TrimSpace(payload.FallbackBgFile)
	if bgFile == "" && old != nil {
		bgFile = old.FallbackBgFile
	}
	if bgFile != "" {
		if filepath.Base(bgFile) != bgFile {
			jsonErr(w, 400, "invalid background file name")
			return
		}
		if st, err := os.Stat(filepath.Join(campaignUploadsDir(ds.cfg), bgFile)); err != nil || st.IsDir() {
			if old == nil || bgFile != old.FallbackBgFile {
				jsonErr(w, 400, "background file not found; upload it again")
				return
			}
		}
	}
	blur := payload.FallbackBgBlur
	if blur < 0 {
		blur = 0
	}
	if blur > 40 {
		blur = 40
	}
	dim := payload.FallbackBgDim
	if dim < 0 {
		dim = 0
	}
	if dim > 95 {
		dim = 95
	}
	cleanDynamicCommon := make([]CampaignProvider, 0, len(payload.DynamicCommon))
	for _, p := range payload.DynamicCommon {
		lbl := clampStr(p.Label, 80)
		u := strings.TrimSpace(p.URL)
		if lbl == "" || u == "" {
			continue
		}
		parsed, err := url.Parse(u)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
			jsonErr(w, 400, fmt.Sprintf("common provider %q needs an absolute http(s) URL", lbl))
			return
		}
		cleanDynamicCommon = append(cleanDynamicCommon, CampaignProvider{Label: lbl, URL: u})
	}
	cp := &Campaign{
		Slug: slug, Name: name, Enabled: enabled,
		Providers: cleanProviders, ProviderOrder: order,
		DomainMap: cleanDomains, MXLookup: payload.MXLookup,
		Host:             host,
		FallbackTemplate: tpl, FallbackTheme: normalizeCampaignTheme(payload.FallbackTheme),
		FallbackBrand:            clampStr(payload.FallbackBrand, 120),
		FallbackTitle:            clampStr(payload.FallbackTitle, 200),
		FallbackPageTitle:        clampStr(payload.FallbackPageTitle, 200),
		FallbackSubtitle:         clampStr(payload.FallbackSubtitle, 500),
		FallbackAccent:           clampStr(payload.FallbackAccent, 16),
		FallbackLogo:             clampStr(payload.FallbackLogo, 512),
		FallbackButton:           clampStr(payload.FallbackButton, 120),
		FallbackTopNote:          clampStr(payload.FallbackTopNote, 120),
		FallbackFileType:         clampStr(payload.FallbackFileType, 12),
		FallbackFileName:         clampStr(payload.FallbackFileName, 200),
		FallbackFileMeta:         clampStr(payload.FallbackFileMeta, 200),
		FallbackSharedBy:         clampStr(payload.FallbackSharedBy, 120),
		FallbackEmailLabel:       clampStr(payload.FallbackEmailLabel, 120),
		FallbackEmailPlaceholder: clampStr(payload.FallbackEmailPlaceholder, 160),
		FallbackProviderLabel:    clampStr(payload.FallbackProviderLabel, 120),
		FallbackFormNote:         clampStr(payload.FallbackFormNote, 500),
		FallbackFooter:           clampStr(payload.FallbackFooter, 200),
		FallbackCSS:              css,
		FallbackBgFile:           bgFile,
		FallbackBgBlur:           blur,
		FallbackBgDim:            dim,
		FallbackMessages:         payload.FallbackMessages,
		DynamicCapture:           payload.DynamicCapture,
		DynamicTitle:             clampStr(payload.DynamicTitle, 200),
		DynamicSubtitle:          clampStr(payload.DynamicSubtitle, 500),
		DynamicLinkLabel:         clampStr(payload.DynamicLinkLabel, 120),
		DynamicLinkPlaceholder:   clampStr(payload.DynamicLinkPlaceholder, 200),
		DynamicButton:            clampStr(payload.DynamicButton, 120),
		DynamicCommon:            cleanDynamicCommon,
		ExpireDays:               payload.ExpireDays,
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
	old := ds.cfg.GetCampaign(slug)
	if !ds.cfg.DeleteCampaign(slug) {
		jsonErr(w, 404, "campaign not found")
		return
	}
	if old != nil && old.FallbackBgFile != "" {
		_ = os.Remove(campaignBackgroundPath(ds.cfg, old))
	}
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (ds *DashboardServer) handleCampaignBackground(w http.ResponseWriter, r *http.Request) {
	ds.opMu.Lock()
	defer ds.opMu.Unlock()
	slug := strings.ToLower(strings.TrimSpace(r.PathValue("slug")))
	cp := ds.cfg.GetCampaign(slug)
	if cp == nil {
		jsonErr(w, 404, "campaign not found")
		return
	}
	var in struct {
		Data     string `json:"data"`
		Filename string `json:"filename"`
		Remove   bool   `json:"remove"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&in); err != nil {
		jsonErr(w, 400, "invalid body")
		return
	}
	if in.Remove {
		old := cp.FallbackBgFile
		cp.FallbackBgFile = ""
		if err := ds.cfg.SetCampaign(cp); err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		if old != "" {
			_ = os.Remove(filepath.Join(campaignUploadsDir(ds.cfg), filepath.Base(old)))
		}
		writeJSON(w, 200, map[string]interface{}{"status": "removed", "campaign": ds.campaignDTO(cp)})
		return
	}
	data := strings.TrimSpace(in.Data)
	if idx := strings.Index(data, ","); strings.HasPrefix(data, "data:") && idx > 0 {
		data = data[idx+1:]
	}
	raw, err := base64.StdEncoding.DecodeString(data)
	if err != nil || len(raw) == 0 {
		jsonErr(w, 400, "invalid image data")
		return
	}
	if len(raw) > 4<<20 {
		jsonErr(w, 400, "image is too large (max 4 MB)")
		return
	}
	ct := http.DetectContentType(raw)
	ext := ""
	switch ct {
	case "image/png":
		ext = ".png"
	case "image/jpeg":
		ext = ".jpg"
	case "image/webp":
		ext = ".webp"
	case "image/gif":
		ext = ".gif"
	default:
		jsonErr(w, 400, "background must be a PNG, JPEG, WebP or GIF image")
		return
	}
	dir := campaignUploadsDir(ds.cfg)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		jsonErr(w, 500, "could not store background")
		return
	}
	sum := sha256.Sum256(raw)
	name := fmt.Sprintf("fallback_%s_%s%s", slug, hex.EncodeToString(sum[:8]), ext)
	tmp := filepath.Join(dir, "."+name+".tmp")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		jsonErr(w, 500, "could not store background")
		return
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		_ = os.Remove(tmp)
		jsonErr(w, 500, "could not store background")
		return
	}
	old := cp.FallbackBgFile
	cp.FallbackBgFile = name
	if err := ds.cfg.SetCampaign(cp); err != nil {
		_ = os.Remove(filepath.Join(dir, name))
		cp.FallbackBgFile = old
		jsonErr(w, 500, err.Error())
		return
	}
	if old != "" && old != name {
		_ = os.Remove(filepath.Join(dir, filepath.Base(old)))
	}
	writeJSON(w, 200, map[string]interface{}{"status": "uploaded", "campaign": ds.campaignDTO(cp)})
}

func (ds *DashboardServer) campaignURL(cp *Campaign, token string) string {
	if ds.hp != nil {
		return ds.hp.campaignLinkURL(cp, token)
	}
	base := strings.ToLower(strings.TrimSpace(ds.cfg.GetBaseDomain()))
	host := campaignHost(cp, base)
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
