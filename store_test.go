package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type fakeApplier struct {
	err   error
	calls int
}

func (f *fakeApplier) Apply(context.Context) error { f.calls++; return f.err }

func setup(t *testing.T, files map[string]string) (*Store, *fakeApplier, string) {
	t.Helper()
	root := t.TempDir()
	for rel, body := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fa := &fakeApplier{}
	return NewStore(root, filepath.Join(root, "state.json"), []string{"auth"}, fa), fa, root
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestListParsesDomainsAndState(t *testing.T) {
	s, _, _ := setup(t, map[string]string{
		"sites/enabled/movies.caddy":   "# domains: movies.piekna2.pl\nmovies.piekna2.pl {}\n",
		"sites/disabled/shop.caddy":    "# note\n# domains: shop.piekna2.pl, www.shop.piekna2.pl\n",
		"sites/enabled/auth.caddy":     "# domains: auth.piekna2.pl\n",
		"sites/enabled/BAD NAME.caddy": "x",
		"sites/enabled/readme.txt":     "x",
		"l4/disabled/ssh.caddy":        "# domains: :2222 (ssh)\n",
	})
	items, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Item{}
	for _, it := range items {
		got[it.Kind+"/"+it.Name] = it
	}
	if len(got) != 4 {
		t.Fatalf("want 4 items, got %d: %+v", len(got), items)
	}
	if g := got["sites/movies"]; !g.Enabled || g.Domains != "movies.piekna2.pl" {
		t.Errorf("movies: %+v", g)
	}
	if g := got["sites/shop"]; g.Enabled || g.Domains != "shop.piekna2.pl, www.shop.piekna2.pl" {
		t.Errorf("shop: %+v", g)
	}
	if !got["sites/auth"].Protected {
		t.Error("auth should be protected")
	}
	if g := got["l4/ssh"]; g.Enabled || g.Domains != ":2222 (ssh)" {
		t.Errorf("ssh: %+v", g)
	}
}

func TestToggleMovesFileAndReloads(t *testing.T) {
	s, fa, root := setup(t, map[string]string{"sites/enabled/movies.caddy": "x"})
	if err := s.Set(context.Background(), "sites", "movies", false, 0); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(root, "sites/enabled/movies.caddy")) || !exists(filepath.Join(root, "sites/disabled/movies.caddy")) {
		t.Fatal("file not moved to disabled")
	}
	if err := s.Set(context.Background(), "sites", "movies", true, 0); err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(root, "sites/enabled/movies.caddy")) || fa.calls != 2 {
		t.Fatalf("not re-enabled / calls=%d", fa.calls)
	}
}

func TestToggleRollsBackWhenCaddyRejects(t *testing.T) {
	s, fa, root := setup(t, map[string]string{"sites/disabled/movies.caddy": "x"})
	fa.err = errors.New("adapt failed")
	err := s.Set(context.Background(), "sites", "movies", true, 0)
	if err == nil || err.Error() != "adapt failed" {
		t.Fatalf("err = %v", err)
	}
	if !exists(filepath.Join(root, "sites/disabled/movies.caddy")) || exists(filepath.Join(root, "sites/enabled/movies.caddy")) {
		t.Fatal("rollback did not restore the disabled file")
	}
}

func TestProtectedCannotBeDisabledButCanBeEnabled(t *testing.T) {
	s, fa, _ := setup(t, map[string]string{"sites/enabled/auth.caddy": "x"})
	if err := s.Set(context.Background(), "sites", "auth", false, 0); !errors.Is(err, ErrProtected) {
		t.Fatalf("err = %v", err)
	}
	if fa.calls != 0 {
		t.Fatal("must not reload on protected")
	}
}

func TestRejectsBadKindAndTraversal(t *testing.T) {
	s, _, _ := setup(t, nil)
	for _, c := range [][2]string{{"sites", "../x"}, {"sites", "a/b"}, {"sites", ""}, {"etc", "movies"}, {"sites", "UPPER"}, {"sites", "a.b"}} {
		if err := s.Set(context.Background(), c[0], c[1], true, 0); !errors.Is(err, ErrInvalid) {
			t.Errorf("%v: err = %v", c, err)
		}
	}
}

func TestNotFoundAndIdempotentAndConflict(t *testing.T) {
	s, fa, _ := setup(t, map[string]string{
		"sites/enabled/a.caddy":  "x",
		"sites/enabled/c.caddy":  "x",
		"sites/disabled/c.caddy": "x",
	})
	if err := s.Set(context.Background(), "sites", "zzz", true, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("not found: %v", err)
	}
	if err := s.Set(context.Background(), "sites", "a", true, 0); err != nil || fa.calls != 0 {
		t.Errorf("idempotent enable: err=%v calls=%d", err, fa.calls)
	}
	if err := s.Set(context.Background(), "sites", "c", false, 0); !errors.Is(err, ErrConflict) {
		t.Errorf("conflict: %v", err)
	}
}

func TestTTLAutoDisableAndPersistence(t *testing.T) {
	s, fa, root := setup(t, map[string]string{"l4/disabled/ssh.caddy": "# domains: :2222\n"})
	base := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return base }
	if err := s.Set(context.Background(), "l4", "ssh", true, time.Hour); err != nil {
		t.Fatal(err)
	}
	items, _ := s.List()
	if items[0].Until == nil || !items[0].Until.Equal(base.Add(time.Hour)) {
		t.Fatalf("until not set: %+v", items[0])
	}

	// a restarted process must still honour the deadline
	s2 := NewStore(root, filepath.Join(root, "state.json"), nil, fa)
	s2.now = func() time.Time { return base.Add(59 * time.Minute) }
	s2.Reap(context.Background(), func(string, string, error) { t.Error("reaped too early") })
	s2.now = func() time.Time { return base.Add(61 * time.Minute) }
	var reaped []string
	s2.Reap(context.Background(), func(k, n string, err error) {
		if err != nil {
			t.Errorf("reap err: %v", err)
		}
		reaped = append(reaped, k+"/"+n)
	})
	if len(reaped) != 1 || !exists(filepath.Join(root, "l4/disabled/ssh.caddy")) {
		t.Fatalf("reaped=%v", reaped)
	}
	if len(s2.expired()) != 0 {
		t.Fatal("deadline should be cleared after reap")
	}
}

func TestManualDisableClearsTTL(t *testing.T) {
	s, _, _ := setup(t, map[string]string{"l4/disabled/ssh.caddy": "x"})
	_ = s.Set(context.Background(), "l4", "ssh", true, time.Hour)
	_ = s.Set(context.Background(), "l4", "ssh", false, 0)
	if len(s.until) != 0 {
		t.Fatalf("ttl left behind: %v", s.until)
	}
}

func TestDomainsOfFallback(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.caddy")
	if err := os.WriteFile(p, []byte("# note\nfoo.example.com, bar.example.com {\n\treverse_proxy x:1\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := domainsOf(p); got != "foo.example.com, bar.example.com" {
		t.Fatalf("got %q", got)
	}
}
