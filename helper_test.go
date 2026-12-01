package registry

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

const (
	sec     = time.Second
	hour    = 3600 * sec
	day     = 24 * hour
	valid72 = 72 * hour
)

// testClock is a settable clock, safe for the sequential tests.
type testClock struct{ t time.Time }

func (c *testClock) Now() time.Time  { return c.t }
func (c *testClock) Set(s int64)     { c.t = time.Unix(s, 0).UTC() }
func (c *testClock) Advance(d int64) { c.t = c.t.Add(time.Duration(d) * sec) }

func baseTime() time.Time { return time.Unix(0, 0).UTC() }

// testStages mirrors the example deployment: dev -> staging -> prod.
func testStages() []StagePolicy {
	return []StagePolicy{
		{Name: "dev", Retention: 86400 * sec},
		{Name: "staging", Immutable: true, RequiredAttestations: []string{"scan", "sbom"},
			AttestationValidity: valid72, Retention: 86400 * sec},
		{Name: "prod", Immutable: true, RequiredAttestations: []string{"scan", "sbom"},
			AttestationValidity: valid72, Retention: 0},
	}
}

func newTest(t *testing.T) (*Registry, *testClock) {
	t.Helper()
	clk := &testClock{t: baseTime()}
	r, err := New(Config{Clock: clk, Stages: testStages()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r, clk
}

func newTestAt(t *testing.T, path string, clk *testClock) *Registry {
	t.Helper()
	r, err := New(Config{Path: path, Clock: clk, Stages: testStages()})
	if err != nil {
		t.Fatalf("New(%s): %v", path, err)
	}
	return r
}

func tempJournal(t *testing.T) string { return filepath.Join(t.TempDir(), "journal.log") }

func mustNoErr(t *testing.T, err error, what string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: unexpected error: %v", what, err)
	}
}

func stageHas(r *Registry, stage, digest string) bool {
	_, ok := r.StageDigest(stage, digest)
	return ok
}

// regWithAttest registers digest in dev under a dev tag and records
// scan+sbom attestations issued at t=0, so it is immediately promotable.
func regWithAttest(t *testing.T, r *Registry, digest string) {
	t.Helper()
	mustNoErr(t, r.Register(digest, "dev-"+digest, nil), "register "+digest)
	attestBoth(t, r, digest, baseTime())
}

// attestBoth records scan and sbom at issued for digest.
func attestBoth(t *testing.T, r *Registry, digest string, issued time.Time) {
	t.Helper()
	mustNoErr(t, r.Attest(digest, "scan", "alice", issued), "scan "+digest)
	mustNoErr(t, r.Attest(digest, "sbom", "alice", issued), "sbom "+digest)
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}
