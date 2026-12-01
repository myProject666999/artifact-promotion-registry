package registry

import (
	"errors"
	"testing"
	"time"
)

// TestEndToEndLifecycle exercises a realistic sequence and verifies that a
// restart mid-way reproduces exactly the same observable state.
func TestEndToEndLifecycle(t *testing.T) {
	path := tempJournal(t)
	clk := &testClock{t: baseTime()}
	r := newTestAt(t, path, clk)

	mustNoErr(t, r.Register("idx", "dev-idx", []string{"amd64", "arm64"}), "register index")
	for _, d := range []string{"idx", "amd64", "arm64"} {
		attestBoth(t, r, d, baseTime())
	}
	mustNoErr(t, r.Promote("dev", "staging", "idx", "v1"), "promote index to staging")

	// Restart here.
	want := r.View()
	mustNoErr(t, r.Close(), "close")
	r2 := newTestAt(t, path, clk)
	if !viewsEqual(want, r2.View()) {
		t.Fatal("state changed across restart")
	}

	// Later, promote staging -> prod with a prod attestation window.
	clk.Set(1000)
	mustNoErr(t, r2.Promote("staging", "prod", "idx", "v1"), "promote to prod")
	if d, _ := r2.HasTag("prod", "v1"); d != "idx" {
		t.Fatalf("prod v1 = %q", d)
	}
	for _, d := range []string{"idx", "amd64", "arm64"} {
		if !stageHas(r2, "prod", d) {
			t.Fatalf("%s missing from prod", d)
		}
	}

	// Retiring the staging tag must not disturb prod.
	mustNoErr(t, r2.DeleteTag("staging", "v1"), "retire staging v1")
	if stageHas(r2, "staging", "idx") == false {
		t.Fatal("retiring a tag must not delete the digest record")
	}
	if d, _ := r2.HasTag("prod", "v1"); d != "idx" {
		t.Fatal("prod tag affected by staging retirement")
	}
	mustNoErr(t, r2.Close(), "close")
}

// TestExpiredAttestationAfterRestart ensures replay preserves issue times and
// that the gate uses the clock at promotion time, not at attest time.
func TestExpiredAttestationAfterRestart(t *testing.T) {
	path := tempJournal(t)
	clk := &testClock{t: baseTime()}
	r := newTestAt(t, path, clk)
	mustNoErr(t, r.Register("d", "dev-d", nil), "register")
	attestBoth(t, r, "d", baseTime())
	mustNoErr(t, r.Close(), "close")

	clk2 := &testClock{t: time.Unix(259200, 0)}
	r2 := newTestAt(t, path, clk2)
	defer r2.Close()
	err := r2.Promote("dev", "staging", "d", "")
	if !errors.Is(err, ErrGateFailed) {
		t.Fatalf("err = %v; want ErrGateFailed after replay", err)
	}
}
