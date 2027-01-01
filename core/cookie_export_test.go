package core

import (
	"testing"

	"github.com/kgretzky/evilginx2/database"
)

// __Host- cookies are rejected by Chrome when exported with a Domain attribute,
// which is what Google's "problem with your cookie settings" page is.
func TestExportCookieAttrs(t *testing.T) {
	host, hostOnly, secure, path := exportCookieAttrs(".google.com", &database.CookieToken{Name: "__Host-GAPS"})
	if host != "google.com" || !hostOnly || !secure || path != "/" {
		t.Fatalf("__Host- exported as %q hostOnly=%v secure=%v path=%q", host, hostOnly, secure, path)
	}

	host, hostOnly, secure, path = exportCookieAttrs(".google.com", &database.CookieToken{Name: "__Secure-1PSID", Path: "/"})
	if host != ".google.com" || hostOnly || !secure {
		t.Fatalf("__Secure- must keep its domain and be secure: %q hostOnly=%v secure=%v", host, hostOnly, secure)
	}

	host, hostOnly, _, path = exportCookieAttrs("accounts.google.com", &database.CookieToken{Name: "OTZ", Path: "/x"})
	if host != "accounts.google.com" || !hostOnly || path != "/x" {
		t.Fatalf("host-only cookie lost its shape: %q hostOnly=%v path=%q", host, hostOnly, path)
	}
}

func TestCookieExportTargetURL(t *testing.T) {
	consumer := map[string]map[string]*database.CookieToken{".live.com": {}, "login.live.com": {}}
	if got := cookieExportTargetURL("Msoft", nil, consumer); got != "https://outlook.live.com/mail/0/" {
		t.Fatalf("consumer Msoft target = %q", got)
	}
	work := map[string]map[string]*database.CookieToken{".login.microsoftonline.com": {}}
	if got := cookieExportTargetURL("Msoft", nil, work); got != "https://outlook.office.com/mail/" {
		t.Fatalf("work Msoft target = %q", got)
	}
}

func TestExportTargetURLDynamicProvider(t *testing.T) {
	inbox := map[string]string{
		"verification_status": "verified",
		"verification_url":    "https://mail.proton.me/u/1/inbox#category=primary",
		"provider_url":        "https://account.proton.me/mail",
	}
	if got := exportTargetURL("dynamic", nil, inbox, nil, ""); got != inbox["verification_url"] {
		t.Fatalf("verified dynamic target = %q, want inbox", got)
	}
	pending := map[string]string{
		"verification_status": "pending",
		"provider_url":        "https://account.proton.me/mail",
	}
	if got := exportTargetURL("dynamic", nil, pending, nil, ""); got != pending["provider_url"] {
		t.Fatalf("pending dynamic target = %q, want provider url", got)
	}
	// A saved BitM profile's last authenticated URL should beat the login host.
	if got := exportTargetURL("Msoft", nil, nil, map[string]map[string]*database.CookieToken{".live.com": {}}, "https://outlook.live.com/mail/0/inbox"); got != "https://outlook.live.com/mail/0/inbox" {
		t.Fatalf("profile last url target = %q", got)
	}
	// Login URLs are skipped in favour of the known mail app mapping.
	if got := exportTargetURL("Msoft", nil, nil, map[string]map[string]*database.CookieToken{".live.com": {}}, "https://login.live.com/oauth"); got != "https://outlook.live.com/mail/0/" {
		t.Fatalf("login last url should fall back, got %q", got)
	}
}
