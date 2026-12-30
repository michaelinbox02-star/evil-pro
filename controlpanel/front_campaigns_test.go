package main

import (
	"strings"
	"testing"
)

func TestBuildCampaignFrontWorkerRoutesCampaignPathsAndQueries(t *testing.T) {
	src := buildCampaignFrontWorker("promo",
		map[string]string{"": "https://go.example.com/c/universal"},
		map[string]string{"universal": "https://go.example.com", "alias": "https://go.example.com"},
		"https://go.example.com")
	for _, want := range []string{
		`"": "https://go.example.com/c/universal"`,
		`"universal": "https://go.example.com"`,
		`"alias": "https://go.example.com"`,
		`"__bitm"`,
		`u.pathname + u.search`,
		`redirect: "manual"`,
		`cacheTtl: 0`,
		`cacheEverything: false`,
		`CF-Connecting-IP`,
		`Strict-Transport-Security`,
		`req.method`,
		`init.body = req.body`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("campaign worker missing %q", want)
		}
	}
}

func TestCampaignFrontWorkerSingleVsShared(t *testing.T) {
	single := buildCampaignFrontWorker("promo", map[string]string{"": "https://go.example.com/c/universal"}, map[string]string{"universal": "https://go.example.com"}, "https://go.example.com")
	if !strings.Contains(single, `if (PAGES[""] !== undefined)`) {
		t.Error("single worker must support catch-all")
	}
	shared := buildCampaignFrontWorker("promo", map[string]string{"alias": "https://go.example.com/c/universal", "other": "https://go.example.com/c/other"}, map[string]string{"universal": "https://go.example.com"}, "https://go.example.com")
	if strings.Contains(shared, `"":`) && strings.Contains(shared, `var PAGES = {\n  "":`) {
		t.Error("shared worker must not carry catch-all")
	}
}
