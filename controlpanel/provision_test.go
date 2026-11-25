package main

import (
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
