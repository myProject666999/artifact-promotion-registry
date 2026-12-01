package registry

import (
	"errors"
	"testing"
	"time"
)

// TestIndexPromotionAllOrNothing covers the "missing sbom on a child" input:
// checking only the index itself would let it through.
func TestIndexPromotionAllOrNothing(t *testing.T) {
	r, _ := newTest(t)
	mustNoErr(t, r.Register("idx", "dev-idx", []string{"c1", "c2"}), "register index")
	attestBoth(t, r, "idx", baseTime())
	attestBoth(t, r, "c1", baseTime())
	// c2 deliberately has no sbom.
	mustNoErr(t, r.Attest("c2", "scan", "alice", baseTime()), "c2 scan only")

	err := r.Promote("dev", "staging", "idx", "")
	if !errors.Is(err, ErrGateFailed) {
		t.Fatalf("err = %v; want ErrGateFailed", err)
	}
	var ge *GateError
	if !errors.As(err, &ge) || !ge.Missing("c2", "sbom") {
		t.Fatalf("problems = %+v; want missing sbom for c2", ge.Problems)
	}
	for _, d := range []string{"idx", "c1", "c2"} {
		if stageHas(r, "staging", d) {
			t.Fatalf("%s leaked into staging after failed index promotion", d)
		}
	}
	// No promotion record may exist in the journal.
	for _, e := range r.Audit() {
		if e.Action == opPromote {
			t.Fatalf("found promote audit row after failed promotion: %+v", e)
		}
	}
}

func TestIndexPromotionMovesChildrenTogether(t *testing.T) {
	r, _ := newTest(t)
	mustNoErr(t, r.Register("idx", "dev-idx", []string{"c1", "c2"}), "register")
	for _, d := range []string{"idx", "c1", "c2"} {
		attestBoth(t, r, d, baseTime())
	}
	mustNoErr(t, r.Promote("dev", "staging", "idx", "v1"), "promote index")
	for _, d := range []string{"idx", "c1", "c2"} {
		if !stageHas(r, "staging", d) {
			t.Fatalf("%s missing from staging", d)
		}
		// Source records are kept for provenance.
		if !stageHas(r, "dev", d) {
			t.Fatalf("%s source record disappeared", d)
		}
	}
	d, ok := r.HasTag("staging", "v1")
	if !ok || d != "idx" {
		t.Fatalf("staging v1 = %q,%v", d, ok)
	}
	// Exactly one promote record, carrying the index and both children.
	n := 0
	for _, e := range r.Audit() {
		if e.Action == opPromote {
			n++
			if e.Digest != "idx" || !equalStrings(e.Children, []string{"c1", "c2"}) {
				t.Fatalf("promote row = %+v", e)
			}
		}
	}
	if n != 1 {
		t.Fatalf("promote records = %d; want 1", n)
	}
}

func TestIndexChildPromotedOutIsProtected(t *testing.T) {
	r, clk := newTest(t)
	mustNoErr(t, r.Register("idx", "dev-idx", []string{"c1"}), "register")
	attestBoth(t, r, "idx", baseTime())
	attestBoth(t, r, "c1", baseTime())
	mustNoErr(t, r.Promote("dev", "staging", "idx", ""), "promote")
	clk.Set(86400 * 10)
	// Nothing in dev may be pruned: idx and c1 were promoted out.
	rep, err := r.Prune("dev")
	mustNoErr(t, err, "prune")
	if len(rep.Removed) != 0 {
		t.Fatalf("pruned %v; promoted records must be kept", rep.Removed)
	}
}

func TestPromoteUntaggedRetainedRecordFails(t *testing.T) {
	r, clk := newTest(t)
	mustNoErr(t, r.Register("d", "v", nil), "register")
	mustNoErr(t, r.DeleteTag("dev", "v"), "delete tag")
	attestBoth(t, r, "d", baseTime())
	clk.Set(10)
	err := r.Promote("dev", "staging", "d", "")
	if !errors.Is(err, ErrDigestNotInSource) {
		t.Fatalf("err = %v; want ErrDigestNotInSource for detached record", err)
	}
}

func TestPromoteIndexWithDetachedChildFails(t *testing.T) {
	r, _ := newTest(t)
	mustNoErr(t, r.Register("idx", "idx-tag", []string{"c1"}), "register idx")
	mustNoErr(t, r.Register("c1", "c1-tag", nil), "register c1")
	mustNoErr(t, r.DeleteTag("dev", "c1-tag"), "detach c1 tag")
	attestBoth(t, r, "idx", baseTime())
	attestBoth(t, r, "c1", baseTime())
	// idx still references c1, so c1 stays referenced.
	err := r.Promote("dev", "staging", "idx", "")
	mustNoErr(t, err, "child referenced by index is a valid source")
}

func TestPromoteUnknownDigest(t *testing.T) {
	r, _ := newTest(t)
	err := r.Promote("dev", "staging", "nope", "")
	if !errors.Is(err, ErrDigestNotInSource) {
		t.Fatalf("err = %v; want ErrDigestNotInSource", err)
	}
}

func TestPromoteToMutablePolicyNotRequiredForEntry(t *testing.T) {
	// Sanity: promoting a plain digest without a tag works and writes one row.
	r, _ := newTest(t)
	mustNoErr(t, r.Register("d", "dev-d", nil), "register")
	attestBoth(t, r, "d", baseTime())
	mustNoErr(t, r.Promote("dev", "staging", "d", ""), "promote")
	v, ok := r.StageDigest("staging", "d")
	if !ok || v.PromotedOut {
		t.Fatalf("staging view = %+v,%v", v, ok)
	}
}

var _ = time.Second
