package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestHandleSleepProxy(t *testing.T) {
	var gotMethod, gotPath string
	var gotSleep bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		u, p, ok := r.BasicAuth()
		if !ok || u != "admin" || p != "pw" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost {
			raw, _ := io.ReadAll(r.Body)
			var in struct {
				Sleeping bool `json:"sleeping"`
			}
			_ = json.Unmarshal(raw, &in)
			gotSleep = in.Sleeping
		} else {
			gotSleep = false
		}
		writeJSON(w, 200, map[string]interface{}{"sleeping": gotSleep})
	}))
	defer srv.Close()

	dir := t.TempDir()
	st, err := NewStoreAt(filepath.Join(dir, "panel.json"))
	if err != nil {
		t.Fatal(err)
	}
	prof, err := st.Upsert(&Profile{
		Host: "203.0.113.10", Domain: "example.com",
		DashboardUser: "admin", DashboardPass: "pw", EngineURL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	a := NewApp(st, "admin", "x")

	get := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/profiles/"+prof.ID+"/sleep", nil)
	req.SetPathValue("id", prof.ID)
	a.handleSleep(get, req)
	if get.Code != 200 || !strings.Contains(get.Body.String(), `"sleeping":false`) {
		t.Fatalf("GET sleep: %d %s", get.Code, get.Body.String())
	}
	if gotMethod != "GET" || gotPath != "/api/v1/sleep" {
		t.Fatalf("engine request = %s %s", gotMethod, gotPath)
	}

	post := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/api/profiles/"+prof.ID+"/sleep", strings.NewReader(`{"sleeping":true}`))
	req2.SetPathValue("id", prof.ID)
	a.handleSleep(post, req2)
	if post.Code != 200 || !strings.Contains(post.Body.String(), `"sleeping":true`) {
		t.Fatalf("POST sleep: %d %s", post.Code, post.Body.String())
	}
	if gotMethod != "POST" || gotPath != "/api/v1/sleep" || !gotSleep {
		t.Fatalf("engine POST = %s %s sleeping=%v", gotMethod, gotPath, gotSleep)
	}
}
