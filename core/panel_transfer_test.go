package core

import (
	"archive/zip"
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDashboardTransferLocallyUIAndExtensionBundle(t *testing.T) {
	for _, want := range []string{
		`data-act="transfer-local"`,
		`data-act="ext-download"`,
		`Your live link stays active`,
		`type: 'DO_INJECT'`,
	} {
		if !strings.Contains(panelJS, want) {
			t.Errorf("panelJS missing %q", want)
		}
	}
	if len(extensionBundleZip) == 0 {
		t.Fatal("embedded extension bundle is empty")
	}
	zr, err := zip.NewReader(bytes.NewReader(extensionBundleZip), int64(len(extensionBundleZip)))
	if err != nil {
		t.Fatalf("extension bundle is not a zip: %v", err)
	}
	found := false
	for _, f := range zr.File {
		if f.Name == "manifest.json" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("extension bundle is missing manifest.json")
	}

	ds := &DashboardServer{}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/extension.zip", nil)
	ds.handleExtensionZip(w, req)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("extension.zip response = %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	if !bytes.HasPrefix(w.Body.Bytes(), []byte("PK")) {
		t.Error("extension.zip body is not a zip")
	}
}
