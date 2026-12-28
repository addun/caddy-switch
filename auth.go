package main

import (
	"context"
	"mime"
	"net"
	"net/http"
	"strings"
)

// protect trusts the identity headers set by Authelia's forward_auth
// (Remote-User / Remote-Groups). Those headers are only meaningful if the
// panel is reachable solely through Caddy; CSW_TRUSTED_PROXIES additionally
// rejects any peer outside the given CIDRs.
func (a *app) protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(a.cfg.trusted) > 0 && !peerTrusted(r.RemoteAddr, a.cfg.trusted) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		user := strings.TrimSpace(r.Header.Get("Remote-User"))
		if user == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !hasGroup(r.Header.Get("Remote-Groups"), a.cfg.group) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			// CSRF: browsers always send Sec-Fetch-Site; reject cross-site writes,
			// and require JSON so a plain cross-origin <form> cannot hit the API.
			if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
				http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, user)))
	})
}

func userFrom(r *http.Request) string {
	u, _ := r.Context().Value(ctxKey{}).(string)
	return u
}

func hasGroup(header, want string) bool {
	for _, g := range strings.Split(header, ",") {
		if strings.TrimSpace(g) == want {
			return true
		}
	}
	return false
}

func peerTrusted(remote string, nets []*net.IPNet) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
