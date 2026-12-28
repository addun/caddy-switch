package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed ui.html
var uiFS embed.FS

type ctxKey struct{}

type config struct {
	listen, conf, socket, group, auditPath, statePath string
	protected                                         []string
	trusted                                           []*net.IPNet
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func loadConfig() (config, error) {
	c := config{
		listen:    env("CSW_LISTEN", ":8080"),
		conf:      env("CSW_CONF", "/etc/caddy"),
		socket:    env("CSW_ADMIN_SOCKET", "/run/caddy/admin.sock"),
		group:     env("CSW_ADMIN_GROUP", "admins"),
		auditPath: env("CSW_AUDIT_LOG", "/data/audit.log"),
		statePath: env("CSW_STATE", "/data/state.json"),
		protected: strings.Split(env("CSW_PROTECTED", "auth,admin"), ","),
	}
	for _, cidr := range strings.Split(os.Getenv("CSW_TRUSTED_PROXIES"), ",") {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			return c, fmt.Errorf("CSW_TRUSTED_PROXIES: %w", err)
		}
		c.trusted = append(c.trusted, n)
	}
	return c, nil
}

type app struct {
	cfg   config
	store *Store
	audit *Audit
}

func main() {
	health := flag.Bool("healthcheck", false, "probe /healthz and exit (for container HEALTHCHECK)")
	flag.Parse()
	cfg, err := loadConfig()
	if err != nil {
		log.Fatal(err)
	}
	if *health {
		_, port, _ := net.SplitHostPort(cfg.listen)
		resp, err := http.Get("http://127.0.0.1:" + port + "/healthz")
		if err != nil || resp.StatusCode != 200 {
			os.Exit(1)
		}
		return
	}

	caddy := NewCaddy(cfg.socket, cfg.conf+"/Caddyfile")
	a := &app{cfg: cfg, store: NewStore(cfg.conf, cfg.statePath, cfg.protected, caddy), audit: NewAudit(cfg.auditPath)}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(20 * time.Second)
		defer t.Stop()
		for {
			a.store.Reap(ctx, func(kind, name string, err error) {
				a.audit.Log(AuditEntry{User: "system:ttl", Action: "disable", Kind: kind, Name: name, Err: errStr(err)})
			})
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()

	srv := &http.Server{Addr: cfg.listen, Handler: a.routes(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 60 * time.Second}
	go func() {
		<-ctx.Done()
		sc, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		_ = srv.Shutdown(sc)
	}()
	log.Printf("caddy-switch listening on %s (conf=%s)", cfg.listen, cfg.conf)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	wg.Wait()
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.Handle("GET /{$}", a.protect(http.HandlerFunc(a.ui)))
	mux.Handle("GET /api/items", a.protect(http.HandlerFunc(a.items)))
	mux.Handle("POST /api/toggle", a.protect(http.HandlerFunc(a.toggle)))
	mux.Handle("GET /api/audit", a.protect(http.HandlerFunc(a.auditList)))
	return secureHeaders(mux)
}

func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (a *app) ui(w http.ResponseWriter, _ *http.Request) {
	b, _ := uiFS.ReadFile("ui.html")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(b)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *app) items(w http.ResponseWriter, r *http.Request) {
	items, err := a.store.List()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"user": userFrom(r), "items": items})
}

type toggleReq struct {
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Enable     bool   `json:"enable"`
	TTLMinutes int    `json:"ttl_minutes"`
}

const maxTTL = 7 * 24 * 60

func (a *app) toggle(w http.ResponseWriter, r *http.Request) {
	var req toggleReq
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.TTLMinutes < 0 || req.TTLMinutes > maxTTL {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	if !req.Enable {
		req.TTLMinutes = 0
	}
	err := a.store.Set(r.Context(), req.Kind, req.Name, req.Enable, time.Duration(req.TTLMinutes)*time.Minute)
	action := "disable"
	if req.Enable {
		action = "enable"
	}
	a.audit.Log(AuditEntry{User: userFrom(r), Remote: r.RemoteAddr, Action: action, Kind: req.Kind, Name: req.Name, TTL: req.TTLMinutes, Err: errStr(err)})
	switch {
	case err == nil:
		writeJSON(w, 200, map[string]bool{"ok": true})
	case errors.Is(err, ErrInvalid):
		writeJSON(w, 400, map[string]string{"error": err.Error()})
	case errors.Is(err, ErrNotFound):
		writeJSON(w, 404, map[string]string{"error": err.Error()})
	case errors.Is(err, ErrProtected):
		writeJSON(w, 403, map[string]string{"error": err.Error()})
	case errors.Is(err, ErrConflict):
		writeJSON(w, 409, map[string]string{"error": err.Error()})
	default:
		log.Printf("toggle %s/%s: %v", req.Kind, req.Name, err)
		writeJSON(w, 502, map[string]string{"error": err.Error()})
	}
}

func (a *app) auditList(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{"entries": a.audit.Tail(50)})
}
