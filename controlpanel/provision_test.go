package main

import (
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
