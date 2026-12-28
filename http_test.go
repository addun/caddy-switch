package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testApp(t *testing.T, files map[string]string, ap Applier) *app {
	t.Helper()
	root := t.TempDir()
	for rel, body := range files {
		p := filepath.Join(root, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte(body), 0o644)
	}
	cfg := config{group: "admins", protected: []string{"auth"}}
	return &app{cfg: cfg, store: NewStore(root, "", cfg.protected, ap), audit: NewAudit(filepath.Join(root, "audit.log"))}
}

func do(h http.Handler, method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "172.18.0.5:4444"
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

var admin = map[string]string{"Remote-User": "adrian", "Remote-Groups": "dev,admins", "Content-Type": "application/json"}

func TestAuthRequired(t *testing.T) {
	a := testApp(t, nil, &fakeApplier{})
	h := a.routes()
	if w := do(h, "GET", "/api/items", "", nil); w.Code != 401 {
		t.Errorf("no user: %d", w.Code)
	}
	if w := do(h, "GET", "/api/items", "", map[string]string{"Remote-User": "x", "Remote-Groups": "users"}); w.Code != 403 {
		t.Errorf("wrong group: %d", w.Code)
	}
	if w := do(h, "GET", "/api/items", "", admin); w.Code != 200 {
		t.Errorf("admin: %d", w.Code)
	}
	if w := do(h, "GET", "/healthz", "", nil); w.Code != 200 {
		t.Errorf("healthz should be open: %d", w.Code)
	}
}

func TestCSRFGuards(t *testing.T) {
	a := testApp(t, map[string]string{"sites/enabled/movies.caddy": "x"}, &fakeApplier{})
	h := a.routes()
	body := `{"kind":"sites","name":"movies","enable":false}`
	cross := map[string]string{"Remote-User": "a", "Remote-Groups": "admins", "Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"}
	if w := do(h, "POST", "/api/toggle", body, cross); w.Code != 403 {
		t.Errorf("cross-site: %d", w.Code)
	}
	form := map[string]string{"Remote-User": "a", "Remote-Groups": "admins", "Content-Type": "application/x-www-form-urlencoded"}
	if w := do(h, "POST", "/api/toggle", body, form); w.Code != 415 {
		t.Errorf("form content-type: %d", w.Code)
	}
}

func TestToggleEndpointStatusCodes(t *testing.T) {
	fa := &fakeApplier{}
	a := testApp(t, map[string]string{"sites/enabled/movies.caddy": "x", "sites/enabled/auth.caddy": "x"}, fa)
	h := a.routes()
	post := func(b string) int { return do(h, "POST", "/api/toggle", b, admin).Code }
	if c := post(`{"kind":"sites","name":"movies","enable":false}`); c != 200 {
		t.Errorf("disable: %d", c)
	}
	if c := post(`{"kind":"sites","name":"auth","enable":false}`); c != 403 {
		t.Errorf("protected: %d", c)
	}
	if c := post(`{"kind":"sites","name":"nope","enable":true}`); c != 404 {
		t.Errorf("missing: %d", c)
	}
	if c := post(`{"kind":"sites","name":"../x","enable":true}`); c != 400 {
		t.Errorf("traversal: %d", c)
	}
	if c := post(`{"kind":"sites","name":"movies","enable":true,"extra":1}`); c != 400 {
		t.Errorf("unknown field: %d", c)
	}
	if c := post(`{"kind":"sites","name":"movies","enable":true,"ttl_minutes":99999}`); c != 400 {
		t.Errorf("ttl too long: %d", c)
	}
	fa.err = context.DeadlineExceeded
	if c := post(`{"kind":"sites","name":"movies","enable":true}`); c != 502 {
		t.Errorf("caddy failure: %d", c)
	}
	w := do(h, "GET", "/api/audit", "", admin)
	var out struct {
		Entries []AuditEntry `json:"entries"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if len(out.Entries) != 5 || out.Entries[0].User != "adrian" {
		t.Errorf("audit entries: %d %+v", len(out.Entries), out.Entries)
	}
}

func TestTrustedProxies(t *testing.T) {
	a := testApp(t, nil, &fakeApplier{})
	_, n, _ := net.ParseCIDR("172.18.0.0/16")
	a.cfg.trusted = []*net.IPNet{n}
	h := a.routes()
	if w := do(h, "GET", "/api/items", "", admin); w.Code != 200 {
		t.Errorf("trusted peer: %d", w.Code)
	}
	r := httptest.NewRequest("GET", "/api/items", nil)
	r.RemoteAddr = "10.9.9.9:1"
	for k, v := range admin {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Errorf("untrusted peer: %d", w.Code)
	}
}
