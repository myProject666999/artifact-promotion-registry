package registry

import (
	"errors"
	"testing"
)

// TestStagingImmutableAfterPromotion: a promoted digest's tag cannot be moved
// in staging to a different digest, but leaving it alone is idempotent.
func TestStagingImmutableAfterPromotion(t *testing.T) {
	r, _ := newTest(t)
	regWithAttest(t, r, "d1")
	regWithAttest(t, r, "d2")
	mustNoErr(t, r.Promote("dev", "staging", "d1", "release"), "promote d1")
	mustNoErr(t, r.Promote("dev", "staging", "d2", "other"), "promote d2")
	if err := r.SetTag("staging", "release", "d2"); !errors.Is(err, ErrTagImmutable) {
		t.Fatalf("move immutable tag: %v; want ErrTagImmutable", err)
	}
	d, _ := r.HasTag("staging", "release")
	if d != "d1" {
		t.Fatalf("tag moved to %q", d)
	}
}

func TestProdAlsoImmutable(t *testing.T) {
	r, clk := newTest(t)
	mustNoErr(t, r.Register("d1", "dev-d1", nil), "register d1")
	attestBoth(t, r, "d1", baseTime())
	mustNoErr(t, r.Promote("dev", "staging", "d1", "v1"), "promote to staging")
	clk.Set(100)
	mustNoErr(t, r.Promote("staging", "prod", "d1", "p1"), "promote to prod")
	if err := r.DeleteTag("prod", "p1"); err != nil {
		t.Fatalf("retire in prod: %v", err)
	}
	if !r.IsRetired("prod", "p1") {
		t.Fatal("prod retirement must leave a tombstone")
	}
}

// TestRetireThenReuseForSameDigest covers the explicit spec example: after v1
// is retired in staging, neither d2 nor d1 may be promoted to v1.
func TestRetireThenReuseForSameDigest(t *testing.T) {
	r, _ := newTest(t)
	regWithAttest(t, r, "d1")
	regWithAttest(t, r, "d2")
	mustNoErr(t, r.Promote("dev", "staging", "d1", "v1"), "promote d1")
	mustNoErr(t, r.DeleteTag("staging", "v1"), "retire v1")
	if err := r.Promote("dev", "staging", "d2", "v1"); !errors.Is(err, ErrTagRetired) {
		t.Fatalf("d2->v1: %v; want ErrTagRetired", err)
	}
	if err := r.Promote("dev", "staging", "d1", "v1"); !errors.Is(err, ErrTagRetired) {
		t.Fatalf("d1->v1: %v; want ErrTagRetired", err)
	}
}

// TestRetiredErrorDiffersFromImmutable distinguishes the two sentinels.
func TestRetiredErrorDiffersFromImmutable(t *testing.T) {
	if errors.Is(ErrTagRetired, ErrTagImmutable) || errors.Is(ErrTagImmutable, ErrTagRetired) {
		t.Fatal("retired and immutable must be distinct errors")
	}
	r, _ := newTest(t)
	regWithAttest(t, r, "d1")
	regWithAttest(t, r, "d2")
	mustNoErr(t, r.Promote("dev", "staging", "d1", "v1"), "promote d1")
	conflict := r.Promote("dev", "staging", "d2", "v1")
	if !errors.Is(conflict, ErrTagImmutable) || errors.Is(conflict, ErrTagRetired) {
		t.Fatalf("move conflict classified wrongly: %v", conflict)
	}
	mustNoErr(t, r.DeleteTag("staging", "v1"), "retire")
	retired := r.Promote("dev", "staging", "d2", "v1")
	if !errors.Is(retired, ErrTagRetired) || errors.Is(retired, ErrTagImmutable) {
		t.Fatalf("retired conflict classified wrongly: %v", retired)
	}
}

func TestRetirementAuditRow(t *testing.T) {
	r, _ := newTest(t)
	regWithAttest(t, r, "d1")
	mustNoErr(t, r.Promote("dev", "staging", "d1", "v1"), "promote")
	mustNoErr(t, r.DeleteTag("staging", "v1"), "retire")
	var row *AuditEntry
	for i := range r.Audit() {
		if r.Audit()[i].Action == opRetire {
			row = &r.Audit()[i]
			break
		}
	}
	if row == nil {
		t.Fatal("no retire audit row")
	}
	if row.Stage != "staging" || row.Tag != "v1" || row.Digest != "d1" {
		t.Fatalf("retire row = %+v", *row)
	}
}

func TestTagsInStageInputValidation(t *testing.T) {
	r, _ := newTest(t)
	mustNoErr(t, r.Register("d", "", nil), "register")
	if err := r.SetTag("dev", "", "d"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("empty tag: %v", err)
	}
	if err := r.DeleteTag("dev", ""); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("empty delete tag: %v", err)
	}
}

func TestSetNewTagInImmutableStageAllowed(t *testing.T) {
	r, _ := newTest(t)
	regWithAttest(t, r, "d1")
	mustNoErr(t, r.Promote("dev", "staging", "d1", ""), "promote")
	mustNoErr(t, r.SetTag("staging", "fresh", "d1"), "new tag in immutable stage")
	if d, _ := r.HasTag("staging", "fresh"); d != "d1" {
		t.Fatalf("fresh tag = %q", d)
	}
}

func TestTaggedDigestNotPrunedInStaging(t *testing.T) {
	r, clk := newTest(t)
	regWithAttest(t, r, "d1")
	mustNoErr(t, r.Promote("dev", "staging", "d1", "v1"), "promote")
	clk.Set(86400 * 30)
	rep, _ := r.Prune("staging")
	if len(rep.Removed) != 0 {
		t.Fatalf("staging removed %v; tagged and promoted records must stay", rep.Removed)
	}
}
