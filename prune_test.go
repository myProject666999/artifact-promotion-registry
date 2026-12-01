package registry

import (
	"testing"
)

func TestPruneRetentionBoundary(t *testing.T) {
	r, clk := newTest(t)
	mustNoErr(t, r.Register("d", "", nil), "register untagged")
	clk.Set(86399)
	rep, err := r.Prune("dev")
	mustNoErr(t, err, "prune at 86399")
	if len(rep.Removed) != 0 {
		t.Fatalf("removed %v at 86399; want retained", rep.Removed)
	}
	clk.Set(86400)
	rep, err = r.Prune("dev")
	mustNoErr(t, err, "prune at 86400")
	if !equalStrings(rep.Removed, []string{"d"}) {
		t.Fatalf("removed = %v; want [d]", rep.Removed)
	}
	if stageHas(r, "dev", "d") {
		t.Fatal("d still present after prune")
	}
}

func TestPruneTaggedDigestClockFromLastUntag(t *testing.T) {
	r, clk := newTest(t)
	mustNoErr(t, r.Register("d", "v1", nil), "register tagged")
	clk.Set(50000)
	mustNoErr(t, r.DeleteTag("dev", "v1"), "delete tag")
	clk.Set(50000 + 86399)
	rep, _ := r.Prune("dev")
	if len(rep.Removed) != 0 {
		t.Fatalf("removed at 86399 after untag: %v", rep.Removed)
	}
	clk.Set(50000 + 86400)
	rep, _ = r.Prune("dev")
	if !equalStrings(rep.Removed, []string{"d"}) {
		t.Fatalf("removed = %v; want [d] at untag+86400", rep.Removed)
	}
}

func TestPruneTagMoveKeepsDigest(t *testing.T) {
	r, clk := newTest(t)
	mustNoErr(t, r.Register("d1", "v", nil), "register d1")
	clk.Set(10)
	mustNoErr(t, r.Register("d2", "", nil), "register d2")
	mustNoErr(t, r.SetTag("dev", "v", "d2"), "move tag")
	clk.Set(10 + 86400)
	rep, _ := r.Prune("dev")
	// d1's clock started at 10; at 10+86400 it is due. d2 is tagged.
	if !equalStrings(rep.Removed, []string{"d1"}) {
		t.Fatalf("removed = %v; want [d1]", rep.Removed)
	}
}

func TestPruneIndexChildClockStartsAtIndexRemoval(t *testing.T) {
	r, clk := newTest(t)
	// The spec example: index I tagged t, children c1,c2 untagged.
	mustNoErr(t, r.Register("I", "t", []string{"c1", "c2"}), "register index")
	clk.Set(3600)
	mustNoErr(t, r.DeleteTag("dev", "t"), "delete tag")

	clk.Set(90000)
	rep, _ := r.Prune("dev")
	if !equalStrings(rep.Removed, []string{"I"}) {
		t.Fatalf("first prune removed = %v; want [I]", rep.Removed)
	}
	// Same call must not cascade to children.
	for _, c := range []string{"c1", "c2"} {
		if !stageHas(r, "dev", c) {
			t.Fatalf("%s removed in the same call as its index", c)
		}
	}
	// Children's unreferenced clock now starts at 90000; due at 176400.
	clk.Set(90000 + 86400 - 1)
	rep, _ = r.Prune("dev")
	if len(rep.Removed) != 0 {
		t.Fatalf("children removed one second early: %v", rep.Removed)
	}
	clk.Set(176400)
	rep, _ = r.Prune("dev")
	if !equalStrings(rep.Removed, []string{"c1", "c2"}) {
		t.Fatalf("second prune removed = %v; want [c1 c2]", rep.Removed)
	}
}

func TestPruneSkipsPromotedAndReferences(t *testing.T) {
	r, clk := newTest(t)
	mustNoErr(t, r.Register("keep", "k", nil), "register kept")
	mustNoErr(t, r.Register("gone", "", nil), "register prunable")
	mustNoErr(t, r.Register("aidx", "i", []string{"child"}), "register index")
	attestBoth(t, r, "keep", baseTime())
	mustNoErr(t, r.Promote("dev", "staging", "keep", ""), "promote keep")
	mustNoErr(t, r.DeleteTag("dev", "i"), "detach index") // index still references child

	clk.Set(86400 * 100)
	rep, _ := r.Prune("dev")
	// keep is promoted (protected); aidx is an index and due (removed); child
	// is referenced by aidx at decision time so it survives this call; gone is
	// due.
	if !equalStrings(rep.Removed, []string{"aidx", "gone"}) {
		t.Fatalf("removed = %v; want [aidx gone]", rep.Removed)
	}
	if !stageHas(r, "dev", "keep") || !stageHas(r, "dev", "child") {
		t.Fatal("promoted or referenced record was removed")
	}
}

func TestPruneZeroRetentionDisabled(t *testing.T) {
	clk := &testClock{t: baseTime()}
	r, err := New(Config{Clock: clk, Stages: []StagePolicy{
		{Name: "dev", Retention: 0},
	}})
	mustNoErr(t, err, "New")
	defer r.Close()
	mustNoErr(t, r.Register("d", "", nil), "register")
	clk.Set(86400 * 1000)
	rep, _ := r.Prune("dev")
	if len(rep.Removed) != 0 {
		t.Fatalf("retention 0 must disable pruning, removed %v", rep.Removed)
	}
	if !stageHas(r, "dev", "d") {
		t.Fatal("d vanished under disabled retention")
	}
}

func TestPruneEmptyWritesNoRecord(t *testing.T) {
	r, clk := newTest(t)
	mustNoErr(t, r.Register("d", "v", nil), "register")
	clk.Set(86400 * 10)
	before := len(r.Audit())
	rep, _ := r.Prune("dev")
	if len(rep.Removed) != 0 {
		t.Fatalf("unexpected removals: %v", rep.Removed)
	}
	if got := len(r.Audit()); got != before {
		t.Fatalf("empty prune wrote %d audit rows", got-before)
	}
}

func TestPruneUnknownStage(t *testing.T) {
	r, _ := newTest(t)
	_, err := r.Prune("nope")
	if err == nil {
		t.Fatal("expected error for unknown stage")
	}
}

// TestPruneSameCallChildNotRemovedThenRemoved reproduces the exact worked
// example from the specification.
func TestPruneSameCallChildNotRemovedThenRemoved(t *testing.T) {
	r, clk := newTest(t)
	mustNoErr(t, r.Register("I", "t", []string{"c1", "c2"}), "register I")
	clk.Set(3600)
	mustNoErr(t, r.DeleteTag("dev", "t"), "delete t")

	clk.Set(90000)
	rep, _ := r.Prune("dev")
	if !equalStrings(rep.Removed, []string{"I"}) {
		t.Fatalf("at 90000 removed %v; want [I]", rep.Removed)
	}
	if !stageHas(r, "dev", "c1") || !stageHas(r, "dev", "c2") {
		t.Fatal("children must survive the call that removed their index")
	}
	// c1,c2 unref clock = 90000, due at 176400.
	clk.Set(176399)
	rep, _ = r.Prune("dev")
	if len(rep.Removed) != 0 {
		t.Fatalf("at 176399 removed %v; want none", rep.Removed)
	}
	clk.Set(176400)
	rep, _ = r.Prune("dev")
	if !equalStrings(rep.Removed, []string{"c1", "c2"}) {
		t.Fatalf("at 176400 removed %v; want [c1 c2]", rep.Removed)
	}
}

// TestSourceRecordsSurviveDownstreamPrune captures the provenance choice: once
// a digest has been promoted out of a stage, that stage's record is permanent,
// even after the final stage legitimately drops its own untagged record.
func TestSourceRecordsSurviveDownstreamPrune(t *testing.T) {
	clk := &testClock{t: baseTime()}
	r, err := New(Config{Clock: clk, Stages: []StagePolicy{
		{Name: "dev", Retention: 86400 * sec},
		{Name: "staging", Immutable: true, RequiredAttestations: []string{"scan", "sbom"},
			AttestationValidity: valid72, Retention: 86400 * sec},
		{Name: "prod", Immutable: true, Retention: 86400 * sec},
	}})
	mustNoErr(t, err, "New")
	defer r.Close()

	mustNoErr(t, r.Register("d", "v1", nil), "register")
	attestBoth(t, r, "d", baseTime())
	mustNoErr(t, r.Promote("dev", "staging", "d", ""), "dev->staging")
	clk.Set(10)
	mustNoErr(t, r.Promote("staging", "prod", "d", ""), "staging->prod")
	// prod's record is untagged (never promoted onward), so it is due after
	// prod's retention; dev and staging records were promoted out.
	clk.Set(10 + 86400)
	if rep, _ := r.Prune("prod"); !equalStrings(rep.Removed, []string{"d"}) {
		t.Fatalf("prod prune = %v; want [d]", rep.Removed)
	}
	clk.Set(10 + 86400*1000)
	if rep, _ := r.Prune("dev"); len(rep.Removed) != 0 {
		t.Fatalf("dev pruned promoted record: %v", rep.Removed)
	}
	if rep, _ := r.Prune("staging"); len(rep.Removed) != 0 {
		t.Fatalf("staging pruned promoted record: %v", rep.Removed)
	}
	if !stageHas(r, "dev", "d") || !stageHas(r, "staging", "d") {
		t.Fatal("provenance chain lost")
	}
}
