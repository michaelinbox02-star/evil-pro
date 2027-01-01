package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The installer used to write *through* the systemd stub symlink, which put the
// setting on /run (tmpfs) and lost it on reboot; DNS then died and the engine
// could not reach the provider. The repair must produce a real file, with
// non-local resolvers (the engine binds :53).
func TestFixResolverCmdReplacesStubSymlink(t *testing.T) {
	c := fixResolverCmd
	if !strings.Contains(c, "-L /etc/resolv.conf") || !strings.Contains(c, "rm -f /etc/resolv.conf") {
		t.Error("must replace a symlinked resolv.conf with a real file")
	}
	for _, ns := range []string{"nameserver 1.1.1.1", "nameserver 8.8.8.8", "nameserver 1.0.0.1"} {
		if !strings.Contains(c, ns) {
			t.Errorf("missing %q", ns)
		}
	}
	if strings.Contains(c, "nameserver 127.") || strings.Contains(c, "nameserver ::1") {
		t.Error("must not point at a localhost resolver: the engine binds :53")
	}
}

func TestInstallOptsWantsWildcard(t *testing.T) {
	cases := []struct {
		opts InstallOpts
		want bool
	}{
		{InstallOpts{}, false},
		{InstallOpts{WithCert: true}, true},
		{InstallOpts{CertMode: "wildcard"}, true},
		{InstallOpts{CertMode: "autocert", WithCert: true}, false},
		{InstallOpts{CertMode: "autocert"}, false},
	}
	for _, c := range cases {
		if got := c.opts.wantsWildcard(); got != c.want {
			t.Errorf("%+v: got %v want %v", c.opts, got, c.want)
		}
	}
}

func TestBuildConfigIncludesDefenseSleepAndFreshDefaults(t *testing.T) {
	a := &App{}
	raw := a.buildConfig(&Profile{Phishlet: "google", Domain: "example.com", DashboardSub: "panel", DashboardUser: "admin", DashboardPass: "pw"}, InstallOpts{}, "203.0.113.10")
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	g := m["general"].(map[string]interface{})
	if g["defense_enabled"] != true {
		t.Errorf("defense_enabled = %v, want true", g["defense_enabled"])
	}
	if p, _ := g["defense_prefix"].(string); !strings.HasPrefix(p, "__d") || len(p) < 6 {
		t.Errorf("defense_prefix = %q", p)
	}
	if g["defense_loading"] != "spinner" {
		t.Errorf("defense_loading = %v", g["defense_loading"])
	}
	if g["sleep_mode"] != false {
		t.Errorf("sleep_mode = %v, want false", g["sleep_mode"])
	}
	if g["domain"] != "example.com" || g["dashboard_sub"] != "panel" {
		t.Errorf("domain/dashboard mismatch: %v %v", g["domain"], g["dashboard_sub"])
	}
}

func TestSystemdUnitDashboardBind(t *testing.T) {
	p := &Profile{InstallDir: "/root/evilginx2", DashboardUser: "admin", DashboardPass: "pw", Domain: "example.com"}
	if u := systemdUnit(p, true); !strings.Contains(u, "-dashboard 127.0.0.1:5000") {
		t.Errorf("secure unit must bind loopback: %s", u)
	}
	if u := systemdUnit(p, false); !strings.Contains(u, "-dashboard 0.0.0.0:5000") {
		t.Errorf("fallback unit must keep remote dashboard: %s", u)
	}
}

func TestLocalPhishletsMetaMarksBitm(t *testing.T) {
	dir := t.TempDir()
	ph := filepath.Join(dir, "phishlets")
	if err := os.MkdirAll(ph, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(ph, "Mchina.yaml"), []byte("name: Mchina\nbitm: true\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ph, "o365new.yaml"), []byte("name: o365new\nbitm: false\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ph, "notes.txt"), []byte("ignored"), 0o644)
	st, err := NewStoreAt(filepath.Join(dir, "panel.json"))
	if err != nil {
		t.Fatal(err)
	}
	_ = st.SetSettings(Settings{RepoDir: dir})
	a := NewApp(st, "admin", "x")
	got := map[string]bool{}
	for _, m := range a.localPhishletsMeta() {
		got[m["name"].(string)] = m["bitm"].(bool)
	}
	if len(got) != 2 || !got["Mchina"] || got["o365new"] {
		t.Fatalf("unexpected phishlet meta: %+v", got)
	}
	if sha256Hex([]byte("abc")) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal("sha256Hex mismatch")
	}
}
