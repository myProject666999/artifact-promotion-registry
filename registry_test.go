package registry

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRegisterAndTagMutableStage(t *testing.T) {
	r, _ := newTest(t)
	if err := r.Register("d1", "latest", nil); err != nil {
		t.Fatal(err)
	}
	d, ok := r.HasTag("dev", "latest")
	if !ok || d != "d1" {
		t.Fatalf("tag latest = %q,%v; want d1,true", d, ok)
	}
	// dev tags move freely
	if err := r.Register("d2", "", nil); err != nil {
		t.Fatal(err)
	}
	mustNoErr(t, r.SetTag("dev", "latest", "d2"), "move dev tag")
	d, _ = r.HasTag("dev", "latest")
	if d != "d2" {
		t.Fatalf("tag latest after move = %q; want d2", d)
	}
}

func TestRegisterIdempotent(t *testing.T) {
	r, _ := newTest(t)
	mustNoErr(t, r.Register("d1", "v1", nil), "first register")
	before := len(r.Audit())
	mustNoErr(t, r.Register("d1", "v1", nil), "second register")
	if got := len(r.Audit()); got != before {
		t.Fatalf("idempotent register wrote %d records; want 0", got-before)
	}
}

func TestRegisterIndexChildren(t *testing.T) {
	r, _ := newTest(t)
	mustNoErr(t, r.Register("idx", "t", []string{"c1", "c2"}), "register index")
	v, ok := r.StageDigest("dev", "idx")
	if !ok {
		t.Fatal("index missing")
	}
	if !equalStrings(v.Children, []string{"c1", "c2"}) {
		t.Fatalf("children = %v", v.Children)
	}
	for _, c := range []string{"c1", "c2"} {
		if !stageHas(r, "dev", c) {
			t.Fatalf("child %s not registered in dev", c)
		}
	}
}

func TestImmutableStageIdempotentTag(t *testing.T) {
	r, clk := newTest(t)
	regWithAttest(t, r, "d1")
	mustNoErr(t, r.Promote("dev", "staging", "d1", "v1"), "promote d1")
	clk.Set(10)
	before := len(r.Audit())
	mustNoErr(t, r.Promote("dev", "staging", "d1", "v1"), "idempotent promote")
	if got := len(r.Audit()); got != before {
		t.Fatalf("idempotent promote wrote %d records", got-before)
	}
	mustNoErr(t, r.SetTag("staging", "v1", "d1"), "idempotent set")
}

func TestImmutableTagConflict(t *testing.T) {
	r, _ := newTest(t)
	regWithAttest(t, r, "d1")
	regWithAttest(t, r, "d2")
	mustNoErr(t, r.Promote("dev", "staging", "d1", "v1"), "promote d1")
	err := r.Promote("dev", "staging", "d2", "v1")
	if !errors.Is(err, ErrTagImmutable) {
		t.Fatalf("promote d2 to v1: err = %v; want ErrTagImmutable", err)
	}
	if stageHas(r, "staging", "d2") {
		t.Fatal("d2 should not be in staging after conflict")
	}
}

func TestRetiredTag(t *testing.T) {
	r, _ := newTest(t)
	regWithAttest(t, r, "d1")
	regWithAttest(t, r, "d2")
	mustNoErr(t, r.Promote("dev", "staging", "d1", "v1"), "promote d1")
	mustNoErr(t, r.DeleteTag("staging", "v1"), "retire v1")
	if !r.IsRetired("staging", "v1") {
		t.Fatal("v1 should be retired")
	}
	// Neither a different digest nor the same one may reuse the name.
	if err := r.Promote("dev", "staging", "d2", "v1"); !errors.Is(err, ErrTagRetired) {
		t.Fatalf("promote d2 to retired v1: %v; want ErrTagRetired", err)
	}
	// d1 is already in staging; promoting it again with v1 must still be refused.
	if err := r.Promote("dev", "staging", "d1", "v1"); !errors.Is(err, ErrTagRetired) {
		t.Fatalf("promote d1 to retired v1: %v; want ErrTagRetired", err)
	}
	if err := r.SetTag("staging", "v1", "d1"); !errors.Is(err, ErrTagRetired) {
		t.Fatalf("SetTag retired: %v; want ErrTagRetired", err)
	}
}

func TestDevDeleteLeavesNoTombstone(t *testing.T) {
	r, _ := newTest(t)
	mustNoErr(t, r.Register("d1", "v1", nil), "register")
	mustNoErr(t, r.DeleteTag("dev", "v1"), "delete dev tag")
	if r.IsRetired("dev", "v1") {
		t.Fatal("dev delete must not retire")
	}
	mustNoErr(t, r.Register("d2", "", nil), "register d2")
	mustNoErr(t, r.SetTag("dev", "v1", "d2"), "reuse dev tag name")
}

func TestStageAdjacency(t *testing.T) {
	r, _ := newTest(t)
	regWithAttest(t, r, "d1")
	if err := r.Promote("dev", "prod", "d1", ""); !errors.Is(err, ErrStageNotAdjacent) {
		t.Fatalf("dev->prod: %v; want ErrStageNotAdjacent", err)
	}
	if err := r.Promote("staging", "dev", "d1", ""); !errors.Is(err, ErrStageNotAdjacent) {
		t.Fatalf("staging->dev: %v; want ErrStageNotAdjacent", err)
	}
}

func TestDigestNotInSource(t *testing.T) {
	r, _ := newTest(t)
	regWithAttest(t, r, "d1")
	if err := r.Promote("staging", "prod", "d1", ""); !errors.Is(err, ErrDigestNotInSource) {
		t.Fatalf("promote from empty staging: %v; want ErrDigestNotInSource", err)
	}
}

func TestGateExpiryBoundary(t *testing.T) {
	r, clk := newTest(t)
	mustNoErr(t, r.Register("d", "dev-d", nil), "register d")
	// Attestations at time 0.
	mustNoErr(t, r.Attest("d", "scan", "alice", baseTime()), "attest scan")
	mustNoErr(t, r.Attest("d", "sbom", "alice", baseTime()), "attest sbom")

	clk.Set(259199)
	mustNoErr(t, r.Promote("dev", "staging", "d", ""), "promote at 259199")

	// Fresh digest to test the exact expiry instant.
	mustNoErr(t, r.Register("e", "dev-e", nil), "register e")
	mustNoErr(t, r.Attest("e", "scan", "alice", baseTime()), "attest e scan")
	mustNoErr(t, r.Attest("e", "sbom", "alice", baseTime()), "attest e sbom")
	clk.Set(259200)
	err := r.Promote("dev", "staging", "e", "")
	if !errors.Is(err, ErrGateFailed) {
		t.Fatalf("promote exactly at expiry: %v; want ErrGateFailed", err)
	}
	var ge *GateError
	if !errors.As(err, &ge) {
		t.Fatalf("not a GateError: %v", err)
	}
	if !ge.Expired("e", "scan") || !ge.Expired("e", "sbom") {
		t.Fatalf("problems = %+v; want both expired", ge.Problems)
	}
}

func TestGateMixedExpiryReportsKindAndDigest(t *testing.T) {
	r, clk := newTest(t)
	mustNoErr(t, r.Register("d", "dev-d", nil), "register")
	mustNoErr(t, r.Attest("d", "scan", "alice", baseTime()), "scan at 0")
	mustNoErr(t, r.Attest("d", "sbom", "alice", time.Unix(100000, 0)), "sbom at 100000")
	clk.Set(300000)
	err := r.Promote("dev", "staging", "d", "")
	if !errors.Is(err, ErrGateFailed) {
		t.Fatalf("err = %v; want ErrGateFailed", err)
	}
	var ge *GateError
	if !errors.As(err, &ge) {
		t.Fatal("not GateError")
	}
	if len(ge.Problems) != 1 || !ge.Expired("d", "scan") {
		t.Fatalf("problems = %+v; want exactly scan expired for d", ge.Problems)
	}
	if !strings.Contains(err.Error(), "scan") || !strings.Contains(err.Error(), `"d"`) {
		t.Fatalf("error text missing kind/digest: %v", err)
	}
}

func TestGateNewestAttestationWins(t *testing.T) {
	r, clk := newTest(t)
	mustNoErr(t, r.Register("d", "dev-d", nil), "register")
	mustNoErr(t, r.Attest("d", "scan", "alice", baseTime()), "old scan")
	mustNoErr(t, r.Attest("d", "scan", "bob", time.Unix(200000, 0)), "new scan")
	mustNoErr(t, r.Attest("d", "sbom", "alice", time.Unix(200000, 0)), "sbom")
	// Newest scan expires at 200000+259200 = 459200.
	clk.Set(400000)
	mustNoErr(t, r.Promote("dev", "staging", "d", ""), "newest scan wins")
}

func TestGateMissingAttestation(t *testing.T) {
	r, _ := newTest(t)
	mustNoErr(t, r.Register("d", "dev-d", nil), "register")
	mustNoErr(t, r.Attest("d", "scan", "alice", baseTime()), "scan")
	err := r.Promote("dev", "staging", "d", "")
	var ge *GateError
	if !errors.As(err, &ge) || !ge.Missing("d", "sbom") {
		t.Fatalf("err = %v; want missing sbom", err)
	}
}

func TestStageIntrospection(t *testing.T) {
	r, _ := newTest(t)
	if got := r.EntryStage(); got != "dev" {
		t.Fatalf("EntryStage = %q", got)
	}
	if got := r.StageNames(); !equalStrings(got, []string{"dev", "staging", "prod"}) {
		t.Fatalf("StageNames = %v", got)
	}
}
