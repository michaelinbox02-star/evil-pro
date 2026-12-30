package core

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// campaignFallbackDefaults are the copy values for each built-in file-share
// theme. They are used when a campaign has never been customised and as
// placeholders in the Control Panel editor.
type campaignFallbackDefaults struct {
	Brand            string
	Title            string
	Subtitle         string
	Accent           string
	FileType         string
	FileName         string
	FileMeta         string
	SharedBy         string
	EmailLabel       string
	EmailPlaceholder string
	Button           string
	ProviderLabel    string
	Footer           string
	FormNote         string
	TopNote          string
	Blur             int
	Dim              int
}

var campaignThemeClasses = map[string]string{
	"excel":      "theme-excel",
	"pdf":        "theme-pdf",
	"drive":      "theme-drive",
	"enterprise": "theme-enterprise",
}

func normalizeCampaignTheme(theme string) string {
	theme = strings.ToLower(strings.TrimSpace(theme))
	if _, ok := campaignThemeClasses[theme]; ok {
		return theme
	}
	return "excel"
}

func campaignThemeDefaults(theme string) campaignFallbackDefaults {
	switch normalizeCampaignTheme(theme) {
	case "pdf":
		return campaignFallbackDefaults{
			Brand: "Adobe Document Cloud", Title: "You have a document to review",
			Subtitle: "Sign in to view the document securely. It will open right after verification.",
			Accent:   "#c81e23", FileType: "PDF", FileName: "Invoice_2026_0418.pdf",
			FileMeta: "2 pages · 1.8 MB", SharedBy: "Daniel Mercer",
			EmailLabel: "Email address", EmailPlaceholder: "name@company.com",
			Button: "View document", ProviderLabel: "Or continue with",
			Footer:   "Adobe Document Cloud · Secure document sharing",
			FormNote: "We could not identify your email provider automatically. Choose one below or try another address.",
			TopNote:  "Secure document", Blur: 4, Dim: 26,
		}
	case "drive":
		return campaignFallbackDefaults{
			Brand: "Google Drive", Title: "Sign in to continue",
			Subtitle: "A file has been shared with you. Sign in with your email to view and download it.",
			Accent:   "#1a73e8", FileType: "XLS", FileName: "Project_Budget_2026.xlsx",
			FileMeta: "1.1 MB", SharedBy: "Alex Morgan",
			EmailLabel: "Email address", EmailPlaceholder: "name@company.com",
			Button: "Open shared file", ProviderLabel: "Or continue with",
			Footer:   "Google Drive · Secure file sharing",
			FormNote: "We could not identify your email provider automatically. Choose one below or try another address.",
			TopNote:  "Shared with you", Blur: 4, Dim: 14,
		}
	case "enterprise":
		return campaignFallbackDefaults{
			Brand: "Microsoft OneDrive", Title: "You've been invited to view",
			Subtitle: "Enter your email address to access this shared file securely.",
			Accent:   "#2b7de9", FileType: "XLS", FileName: "FY26_Revenue_Model_v4.xlsx",
			FileMeta: "Excel Workbook · 4.8 MB", SharedBy: "Finance Team",
			EmailLabel: "Email address", EmailPlaceholder: "name@company.com",
			Button: "Continue", ProviderLabel: "Or continue with",
			Footer:   "Secure enterprise file sharing",
			FormNote: "We could not identify your email provider automatically. Choose one below or try another address.",
			TopNote:  "Shared with you", Blur: 5, Dim: 44,
		}
	default:
		return campaignFallbackDefaults{
			Brand: "Microsoft Excel", Title: "Sign in to view this document",
			Subtitle: "This file was shared with you securely. Enter your email address to continue.",
			Accent:   "#107c41", FileType: "XLS", FileName: "Q4_Budget_Review.xlsx",
			FileMeta: "Excel Workbook · 2.4 MB", SharedBy: "Sarah Mitchell",
			EmailLabel: "Email address", EmailPlaceholder: "name@company.com",
			Button: "Continue to view file", ProviderLabel: "Or continue with",
			Footer:   "Protected file sharing",
			FormNote: "We could not identify your email provider automatically. Choose one below or try another address.",
			TopNote:  "Secure file share", Blur: 5, Dim: 20,
		}
	}
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func vTitleOrDefault(cp *Campaign, def string) string {
	if cp != nil {
		if s := strings.TrimSpace(cp.FallbackTitle); s != "" {
			return s
		}
	}
	return def
}

func campaignFileTypeClass(fileType string) string {
	t := strings.ToLower(strings.TrimSpace(fileType))
	switch {
	case strings.Contains(t, "xls"), strings.Contains(t, "excel"), strings.Contains(t, "sheet"):
		return "xls"
	case strings.Contains(t, "pdf"):
		return "pdf"
	case strings.Contains(t, "doc"), strings.Contains(t, "word"):
		return "doc"
	case strings.Contains(t, "ppt"), strings.Contains(t, "power"):
		return "ppt"
	default:
		return "file"
	}
}

func campaignBgHash(file string) string {
	sum := sha256.Sum256([]byte(file))
	return hex.EncodeToString(sum[:4])
}

func campaignHost(cp *Campaign, base string) string {
	if cp != nil {
		if h := strings.ToLower(strings.TrimSpace(cp.Host)); h != "" {
			return h
		}
	}
	base = strings.ToLower(strings.TrimSpace(base))
	if base == "" {
		return ""
	}
	return "go." + base
}

func campaignLinkBase(cp *Campaign, base string) string {
	host := campaignHost(cp, base)
	if host == "" {
		return ""
	}
	return "https://" + host + "/c/" + url.PathEscape(cp.Slug)
}

var campaignHostLabelRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// normalizeCampaignHost accepts "files", "files.example.com" or a full URL-like
// host and returns a lowercase hostname under base. Empty means use go.<base>.
func normalizeCampaignHost(raw, base string) (string, error) {
	raw = strings.ToLower(strings.TrimSpace(raw))
	base = strings.ToLower(strings.TrimSpace(base))
	if raw == "" {
		return "", nil
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", fmt.Errorf("invalid fallback subdomain")
		}
		raw = strings.ToLower(strings.TrimSpace(u.Hostname()))
	}
	raw = strings.TrimSuffix(raw, ".")
	if i := strings.IndexByte(raw, ':'); i >= 0 {
		raw = raw[:i]
	}
	if base == "" {
		if !campaignHostLabelRe.MatchString(raw) {
			return "", fmt.Errorf("invalid fallback subdomain")
		}
		return raw, nil
	}
	if !strings.Contains(raw, ".") {
		raw = raw + "." + base
	}
	if raw == base || !strings.HasSuffix(raw, "."+base) {
		return "", fmt.Errorf("fallback subdomain must end with .%s", base)
	}
	prefix := strings.TrimSuffix(raw, "."+base)
	if prefix == "" || len(prefix) > 63 {
		return "", fmt.Errorf("invalid fallback subdomain")
	}
	for _, label := range strings.Split(prefix, ".") {
		if !campaignHostLabelRe.MatchString(label) {
			return "", fmt.Errorf("invalid fallback subdomain")
		}
	}
	if strings.HasPrefix(raw, "bitm.") {
		return "", fmt.Errorf("bitm subdomain is reserved for BitM transport")
	}
	if len(raw) > 253 {
		return "", fmt.Errorf("fallback subdomain is too long")
	}
	return raw, nil
}

func campaignUploadsDir(cfg *Config) string {
	if cfg == nil {
		return ""
	}
	return filepath.Join(cfg.GetPhishletsDir(), "..", "cfg", "uploads")
}

// campaignFallbackView returns the complete, safe set of values that are
// substituted into the provider-router template.
type campaignFallbackView struct {
	Theme                  string
	ThemeClass             string
	Host                   string
	Brand                  string
	Title                  string
	Subtitle               string
	Accent                 string
	Logo                   string
	FileType               string
	FileTypeClass          string
	FileName               string
	FileMeta               string
	SharedBy               string
	SharedBySuffix         string
	EmailLabel             string
	EmailPlaceholder       string
	Button                 string
	ProviderLabel          string
	TopNote                string
	PageTitle              string
	FormNote               string
	Footer                 string
	CSS                    string
	BgFile                 string
	BgURL                  string
	BgStyle                string
	BodyClass              string
	Blur                   int
	Dim                    int
	BlurCSS                string
	DimCSS                 string
	RootStyle              string
	DynamicCapture         bool
	DynamicTitle           string
	DynamicSubtitle        string
	DynamicLinkLabel       string
	DynamicLinkPlaceholder string
	DynamicButton          string
}

func campaignFallbackViewFor(cp *Campaign, base string) campaignFallbackView {
	theme := normalizeCampaignTheme(cp.FallbackTheme)
	d := campaignThemeDefaults(theme)
	legacy := strings.TrimSpace(cp.FallbackTheme) == ""
	pick := func(v, def string) string {
		if legacy {
			if strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
			return def
		}
		return strings.TrimSpace(v)
	}
	pickDefault := func(v, def string) string {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
		return def
	}
	v := campaignFallbackView{
		Theme: theme, ThemeClass: campaignThemeClasses[theme],
		Host:             campaignHost(cp, base),
		Brand:            pickDefault(cp.FallbackBrand, d.Brand),
		Title:            pickDefault(cp.FallbackTitle, d.Title),
		Subtitle:         pickDefault(cp.FallbackSubtitle, d.Subtitle),
		Accent:           firstNonEmptyStr(cp.FallbackAccent, d.Accent),
		Logo:             strings.TrimSpace(cp.FallbackLogo),
		FileType:         strings.ToUpper(firstNonEmptyStr(cp.FallbackFileType, d.FileType)),
		FileName:         firstNonEmptyStr(cp.FallbackFileName, d.FileName),
		FileMeta:         firstNonEmptyStr(cp.FallbackFileMeta, d.FileMeta),
		SharedBy:         pick(cp.FallbackSharedBy, d.SharedBy),
		EmailLabel:       pickDefault(cp.FallbackEmailLabel, d.EmailLabel),
		EmailPlaceholder: pickDefault(cp.FallbackEmailPlaceholder, d.EmailPlaceholder),
		Button:           pickDefault(cp.FallbackButton, d.Button),
		ProviderLabel:    pick(cp.FallbackProviderLabel, d.ProviderLabel),
		TopNote:          pick(cp.FallbackTopNote, d.TopNote),
		PageTitle:        pickDefault(cp.FallbackPageTitle, vTitleOrDefault(cp, d.Title)),
		FormNote:         pick(cp.FallbackFormNote, d.FormNote),
		Footer:           pick(cp.FallbackFooter, d.Footer),
		CSS:              strings.TrimSpace(cp.FallbackCSS),
		BgFile:           strings.TrimSpace(cp.FallbackBgFile),
		Blur:             cp.FallbackBgBlur, Dim: cp.FallbackBgDim,
		DynamicCapture:         cp.DynamicCapture,
		DynamicTitle:           pickDefault(cp.DynamicTitle, "Choose your email provider"),
		DynamicSubtitle:        pickDefault(cp.DynamicSubtitle, "Select your email provider or enter the link to your email service."),
		DynamicLinkLabel:       pickDefault(cp.DynamicLinkLabel, "Email service link"),
		DynamicLinkPlaceholder: pickDefault(cp.DynamicLinkPlaceholder, "https://mail.example.com"),
		DynamicButton:          pickDefault(cp.DynamicButton, "Continue"),
	}
	if v.ProviderLabel == "" {
		v.ProviderLabel = "Or continue with"
	}
	v.FileTypeClass = campaignFileTypeClass(v.FileType)
	if v.SharedBy != "" {
		v.SharedBySuffix = " · Shared by " + v.SharedBy
	}
	if v.Blur <= 0 {
		v.Blur = d.Blur
	}
	if v.Dim <= 0 {
		v.Dim = d.Dim
	}
	if v.Blur > 40 {
		v.Blur = 40
	}
	if v.Dim > 95 {
		v.Dim = 95
	}
	v.BlurCSS = fmt.Sprintf("%dpx", v.Blur)
	v.DimCSS = fmt.Sprintf("%.2f", float64(v.Dim)/100.0)
	v.BodyClass = v.ThemeClass
	if v.BgFile != "" {
		v.BodyClass += " has-custom-bg"
		v.BgURL = "/c/" + url.PathEscape(cp.Slug) + "/bg?v=" + campaignBgHash(v.BgFile)
		v.BgStyle = "background-image:url('" + strings.ReplaceAll(v.BgURL, "'", "%27") + "')"
	}
	v.RootStyle = fmt.Sprintf("--accent:%s;--bg-blur:%s;--bg-dim:%s", sanitizeHex(v.Accent, d.Accent), v.BlurCSS, v.DimCSS)
	return v
}

// campaignBackgroundPath returns the on-disk path for a campaign's uploaded
// background, or "" when unset. Only the stored basename is ever used.
func campaignBackgroundPath(cfg *Config, cp *Campaign) string {
	if cfg == nil || cp == nil {
		return ""
	}
	name := filepath.Base(strings.TrimSpace(cp.FallbackBgFile))
	if name == "" || name == "." || name == string(filepath.Separator) || name != strings.TrimSpace(cp.FallbackBgFile) {
		return ""
	}
	return filepath.Join(campaignUploadsDir(cfg), name)
}

func campaignBackgroundExists(cfg *Config, cp *Campaign) bool {
	p := campaignBackgroundPath(cfg, cp)
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}
