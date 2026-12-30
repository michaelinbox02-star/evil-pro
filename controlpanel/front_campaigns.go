package main

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

type engineCampaignLink struct {
	Slug        string `json:"slug"`
	Label       string `json:"label"`
	Host        string `json:"host"`
	Enabled     bool   `json:"enabled"`
	IsPrimary   bool   `json:"is_primary"`
	URL         string `json:"url"`
	Front       string `json:"front"`
	FrontOn     bool   `json:"front_on"`
	FrontWorker string `json:"front_worker"`
	FrontURL    string `json:"front_url"`
}

type engineCampaign struct {
	Slug    string               `json:"slug"`
	Name    string               `json:"name"`
	Links   []engineCampaignLink `json:"links"`
	Front   string               `json:"front"`
	FrontOn bool                 `json:"front_on"`
}

func (a *App) engineCampaigns(p *Profile) ([]engineCampaign, error) {
	var out struct {
		Campaigns []engineCampaign `json:"campaigns"`
	}
	code, err := a.engineCall(p, "GET", "campaigns", nil, &out)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, fmt.Errorf("engine returned HTTP %d", code)
	}
	return out.Campaigns, nil
}

type campaignFrontLink struct {
	Campaign string `json:"campaign"`
	Slug     string `json:"slug"`
	Label    string `json:"label"`
	Worker   string `json:"worker"`
	URL      string `json:"url"`
	FrontURL string `json:"front_url"`
}

type campaignFrontGroup struct {
	link       engineCampaignLink
	campaign   string
	origin     string
	originHost string
}

// handleCampaignFrontDeploy uploads Workers for campaigns whose link has the
// Cloudflare front enabled. It mirrors the redirect-page deploy flow: one
// Worker per label (single link gets the bare workers.dev host; shared labels
// route by link slug), then stores each resulting front URL back on the engine.
func (a *App) handleCampaignFrontDeploy(w http.ResponseWriter, r *http.Request) {
	p := a.store.Get(r.PathValue("id"))
	if p == nil {
		jsonErr(w, 404, "profile not found")
		return
	}
	if strings.TrimSpace(p.CFToken) == "" {
		jsonErr(w, 400, "no Cloudflare API token on this profile: add one in the Cloudflare tab first")
		return
	}
	if p.Domain == "" {
		jsonErr(w, 400, "profile has no domain")
		return
	}
	campaigns, err := a.engineCampaigns(p)
	if err != nil {
		jsonErr(w, 502, "cannot read campaigns from the engine: "+err.Error())
		return
	}

	groups := map[string][]campaignFrontGroup{}
	skipped := 0
	for _, cp := range campaigns {
		links := cp.Links
		if len(links) == 0 {
			links = []engineCampaignLink{{Slug: cp.Slug, Label: cp.Name, Enabled: true, URL: "", FrontOn: cp.FrontOn}}
		}
		for _, l := range links {
			if !l.Enabled || !l.FrontOn || strings.TrimSpace(l.URL) == "" || strings.TrimSpace(l.Slug) == "" {
				skipped++
				continue
			}
			label := sanitizeLabel(l.FrontWorker)
			if label == "" {
				label = sanitizeLabel(l.Slug)
			}
			if label == "" {
				label = "campaign"
			}
			u, err := url.Parse(l.URL)
			if err != nil || u.Host == "" {
				skipped++
				continue
			}
			groups[label] = append(groups[label], campaignFrontGroup{
				link: l, campaign: cp.Slug, origin: l.URL, originHost: u.Scheme + "://" + u.Host,
			})
		}
	}
	if len(groups) == 0 {
		jsonErr(w, 400, "no campaign links have a workers.dev front enabled: edit a campaign, set Cloudflare front to on, save and try again")
		return
	}
	labels := make([]string, 0, len(groups))
	for l := range groups {
		labels = append(labels, l)
	}
	sort.Strings(labels)

	acct, err := cfAccountIDFromZone(p.CFToken, p.Domain)
	if err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	sub, err := cfEnsureWorkersSubdomain(p.CFToken, acct, baseLabel(p.Domain))
	if err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	if sub == "" {
		jsonErr(w, 502, "cloudflare returned no workers.dev subdomain for the account")
		return
	}

	fallbackOrigin := "https://go." + p.Domain
	linksOut := []campaignFrontLink{}
	saved, failed := 0, 0
	for _, label := range labels {
		grp := groups[label]
		single := len(grp) == 1
		pages := map[string]string{}
		campaignsMap := map[string]string{}
		for _, g := range grp {
			key := g.link.Slug
			if single {
				key = ""
			}
			pages[key] = strings.TrimRight(g.origin, "/")
			campaignsMap[g.link.Slug] = g.originHost
			if g.campaign != "" {
				campaignsMap[g.campaign] = g.originHost
			}
		}
		if err := cfPutWorkerScript(p.CFToken, acct, label, buildCampaignFrontWorker(label, pages, campaignsMap, fallbackOrigin)); err != nil {
			jsonErr(w, 502, err.Error())
			return
		}
		if err := cfEnableWorkerRoute(p.CFToken, acct, label, true); err != nil {
			jsonErr(w, 502, err.Error())
			return
		}
		for _, g := range grp {
			public := "https://" + label + "." + sub + ".workers.dev"
			if !single {
				public += "/" + g.link.Slug
			}
			code, cerr := a.engineCall(p, "POST", fmt.Sprintf("campaigns/%s/front", url.PathEscape(g.campaign)),
				map[string]string{"link": g.link.Slug, "front_url": public}, nil)
			if cerr == nil && (code == 200 || code == 204) {
				saved++
			} else {
				failed++
			}
			linksOut = append(linksOut, campaignFrontLink{
				Campaign: g.campaign, Slug: g.link.Slug, Label: g.link.Label,
				Worker: label, URL: public, FrontURL: public,
			})
		}
	}
	writeJSON(w, 200, map[string]interface{}{
		"status":        "deployed",
		"workers":       labels,
		"workers_scope": sub + ".workers.dev",
		"links":         linksOut,
		"links_saved":   saved,
		"links_failed":  failed,
		"skipped":       skipped,
		"cache_policy":  "no-store on the outer response, cf.cacheTtl 0 on the subrequest",
		"ua_forwarded":  true,
	})
}
