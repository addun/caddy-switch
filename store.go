package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Kinds map to sub-directories of the Caddy config root. Every kind has an
// "enabled" and a "disabled" directory; a feature is switched by moving its
// single *.caddy file between the two.
var kinds = map[string]bool{"sites": true, "l4": true}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Applier makes Caddy load the config currently on disk.
type Applier interface {
	Apply(ctx context.Context) error
}

type Item struct {
	Kind      string     `json:"kind"`
	Name      string     `json:"name"`
	Domains   string     `json:"domains"`
	Enabled   bool       `json:"enabled"`
	Protected bool       `json:"protected"`
	Until     *time.Time `json:"until,omitempty"`
}

var (
	ErrNotFound  = errors.New("not found")
	ErrProtected = errors.New("protected: cannot be disabled from the panel")
	ErrInvalid   = errors.New("invalid kind or name")
	ErrConflict  = errors.New("file exists in both enabled and disabled")
)

type Store struct {
	root      string
	statePath string
	protected map[string]bool // "kind/name"
	applier   Applier
	now       func() time.Time

	mu    sync.Mutex
	until map[string]time.Time // "kind/name" -> auto-disable deadline
}

func NewStore(root, statePath string, protected []string, a Applier) *Store {
	p := map[string]bool{}
	for _, n := range protected {
		n = strings.TrimSpace(n)
		if n != "" {
			p[n] = true
		}
	}
	s := &Store{root: root, statePath: statePath, protected: p, applier: a, now: time.Now, until: map[string]time.Time{}}
	s.loadState()
	return s
}

func (s *Store) path(kind, state, name string) string {
	return filepath.Join(s.root, kind, state, name+".caddy")
}

func validate(kind, name string) error {
	if !kinds[kind] || !nameRe.MatchString(name) {
		return ErrInvalid
	}
	return nil
}

// isProtected: a protected entry matches either "name" (any kind) or "kind/name".
func (s *Store) isProtected(kind, name string) bool {
	return s.protected[name] || s.protected[kind+"/"+name]
}

// domainsOf reads the "# domains: ..." header line of a snippet file, falling
// back to the site address line (the first line ending in "{").
func domainsOf(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	fallback := ""
	for i := 0; i < 20 && sc.Scan(); i++ {
		line := strings.TrimSpace(sc.Text())
		if v, ok := strings.CutPrefix(line, "# domains:"); ok {
			return strings.TrimSpace(v)
		}
		if fallback == "" && !strings.HasPrefix(line, "#") && strings.HasSuffix(line, "{") {
			fallback = strings.TrimSpace(strings.TrimSuffix(line, "{"))
		}
	}
	return fallback
}

func (s *Store) List() ([]Item, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Item
	for _, kind := range []string{"sites", "l4"} {
		for _, state := range []string{"enabled", "disabled"} {
			dir := filepath.Join(s.root, kind, state)
			ents, err := os.ReadDir(dir)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			for _, e := range ents {
				n, ok := strings.CutSuffix(e.Name(), ".caddy")
				if !ok || e.IsDir() || !nameRe.MatchString(n) {
					continue
				}
				it := Item{Kind: kind, Name: n, Domains: domainsOf(filepath.Join(dir, e.Name())),
					Enabled: state == "enabled", Protected: s.isProtected(kind, n)}
				if t, ok := s.until[kind+"/"+n]; ok && it.Enabled {
					t := t
					it.Until = &t
				}
				out = append(out, it)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind > out[j].Kind // "sites" first, then "l4"
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// Set enables or disables an item and reloads Caddy. If Caddy rejects the
// resulting config the file is moved back, so disk always matches what runs.
// ttl > 0 (enable only) schedules an automatic disable.
func (s *Store) Set(ctx context.Context, kind, name string, enable bool, ttl time.Duration) error {
	if err := validate(kind, name); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setLocked(ctx, kind, name, enable, ttl)
}

func (s *Store) setLocked(ctx context.Context, kind, name string, enable bool, ttl time.Duration) error {
	if !enable && s.isProtected(kind, name) {
		return ErrProtected
	}
	from, to := "disabled", "enabled"
	if !enable {
		from, to = "enabled", "disabled"
	}
	src, dst := s.path(kind, from, name), s.path(kind, to, name)
	key := kind + "/" + name

	_, errSrc := os.Stat(src)
	_, errDst := os.Stat(dst)
	switch {
	case errSrc == nil && errDst == nil:
		return ErrConflict
	case errSrc != nil && errDst == nil: // already in the requested state
		if enable && ttl > 0 {
			s.until[key] = s.now().Add(ttl)
		} else {
			delete(s.until, key)
		}
		s.saveState()
		return nil
	case errSrc != nil:
		return ErrNotFound
	}

	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if err := os.Rename(src, dst); err != nil {
		return err
	}
	if err := s.applier.Apply(ctx); err != nil {
		if rerr := os.Rename(dst, src); rerr != nil {
			return fmt.Errorf("%w (rollback failed too: %v)", err, rerr)
		}
		return err
	}
	if enable && ttl > 0 {
		s.until[key] = s.now().Add(ttl)
	} else {
		delete(s.until, key)
	}
	s.saveState()
	return nil
}

// Expired returns kind/name keys whose auto-disable deadline has passed.
func (s *Store) expired() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for k, t := range s.until {
		if !s.now().Before(t) {
			out = append(out, k)
		}
	}
	return out
}

// Reap disables every expired item and reports what it did.
func (s *Store) Reap(ctx context.Context, report func(kind, name string, err error)) {
	for _, k := range s.expired() {
		kind, name, _ := strings.Cut(k, "/")
		s.mu.Lock()
		err := s.setLocked(ctx, kind, name, false, 0)
		if errors.Is(err, ErrProtected) || errors.Is(err, ErrNotFound) {
			delete(s.until, k) // cannot ever succeed; stop retrying
			s.saveState()
		}
		s.mu.Unlock()
		report(kind, name, err)
	}
}

func (s *Store) loadState() {
	b, err := os.ReadFile(s.statePath)
	if err != nil {
		return
	}
	m := map[string]time.Time{}
	if json.Unmarshal(b, &m) == nil {
		s.until = m
	}
}

func (s *Store) saveState() {
	if s.statePath == "" {
		return
	}
	b, _ := json.Marshal(s.until)
	tmp := s.statePath + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, s.statePath)
	}
}
