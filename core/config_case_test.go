package core

import (
	"testing"

	"github.com/spf13/viper"
)

// Site names come from phishlet file names; viper lower-cases config keys. A
// mixed-case phishlet used to be dropped by CleanUp and never became an active
// hostname, so every lookup has to fold case.
func TestMixedCaseSiteResolution(t *testing.T) {
	c := &Config{
		cfg:            viper.New(),
		phishlets:      map[string]*Phishlet{"Msoft": {Name: "Msoft"}},
		phishletConfig: map[string]*PhishletConfig{"msoft": {Hostname: "x.test", Enabled: true}},
	}
	if _, err := c.GetPhishlet("Msoft"); err != nil {
		t.Fatalf("exact lookup failed: %v", err)
	}
	if _, err := c.GetPhishlet("msoft"); err != nil {
		t.Fatalf("folded lookup failed: %v", err)
	}
	if d, ok := c.GetSiteDomain("Msoft"); !ok || d != "x.test" {
		t.Fatalf("site domain lookup failed: %q %v", d, ok)
	}
	if !c.IsSiteEnabled("Msoft") {
		t.Fatal("mixed-case site reported as disabled")
	}
	if !c.IsSiteEnabled("MSOFT") {
		t.Fatal("upper-case site reported as disabled")
	}
	c.CleanUp()
	if _, ok := c.phishletConfig["msoft"]; !ok {
		t.Fatal("CleanUp dropped the mixed-case phishlet config")
	}
}
