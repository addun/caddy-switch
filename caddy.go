package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// Caddy talks to the Caddy admin API over a unix socket. Applying means:
// adapt the Caddyfile (Caddy resolves imports and env placeholders itself),
// then load the resulting JSON. A config that fails to adapt or load leaves
// the running config untouched.
type Caddy struct {
	caddyfile string
	client    *http.Client
}

func NewCaddy(socket, caddyfile string) *Caddy {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}
	return &Caddy{caddyfile: caddyfile, client: &http.Client{Transport: tr, Timeout: 30 * time.Second}}
}

func (c *Caddy) post(ctx context.Context, path, ctype string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://caddy-admin"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", ctype)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("caddy admin %s: %w", path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		msg := strings.TrimSpace(string(b))
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			msg = e.Error
		}
		return nil, fmt.Errorf("caddy %s: %s", path, msg)
	}
	return b, nil
}

func (c *Caddy) Apply(ctx context.Context) error {
	src, err := os.ReadFile(c.caddyfile)
	if err != nil {
		return err
	}
	out, err := c.post(ctx, "/adapt", "text/caddyfile", src)
	if err != nil {
		return err
	}
	var adapted struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(out, &adapted); err != nil || len(adapted.Result) == 0 {
		return fmt.Errorf("caddy /adapt: unexpected response")
	}
	_, err = c.post(ctx, "/load", "application/json", adapted.Result)
	return err
}
