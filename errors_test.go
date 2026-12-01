package registry

import (
	"errors"
	"testing"
)

func TestErrorClassification(t *testing.T) {
	r, _ := newTest(t)
	mustNoErr(t, r.Register("d1", "dev-d1", nil), "register d1")
	if err := r.SetTag("nope", "t", "d1"); !errors.Is(err, ErrUnknownStage) {
		t.Fatalf("unknown stage: %v", err)
	}
	if err := r.SetTag("dev", "t", "missing"); !errors.Is(err, ErrUnknownDigest) {
		t.Fatalf("unknown digest: %v", err)
	}
	if err := r.DeleteTag("dev", "absent"); !errors.Is(err, ErrTagNotFound) {
		t.Fatalf("tag not found: %v", err)
	}
	if err := r.Promote("dev", "prod", "d1", ""); !errors.Is(err, ErrStageNotAdjacent) {
		t.Fatalf("not adjacent: %v", err)
	}
	if err := r.Promote("dev", "staging", "ghost", ""); !errors.Is(err, ErrDigestNotInSource) {
		t.Fatalf("not in source: %v", err)
	}
	if err := r.Register("", "", nil); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("empty digest: %v", err)
	}
}

func TestInvalidConfig(t *testing.T) {
	cases := []Config{
		{Stages: testStages()},             // no clock
		{Clock: &testClock{}, Stages: nil}, // no stages
		{Clock: &testClock{}, Stages: []StagePolicy{{Name: "a", Immutable: true}}},                                  // immutable entry
		{Clock: &testClock{}, Stages: []StagePolicy{{Name: "a"}, {Name: "a"}}},                                      // duplicate
		{Clock: &testClock{}, Stages: []StagePolicy{{Name: "a", RequiredAttestations: []string{"x"}}}},              // gated entry
		{Clock: &testClock{}, Stages: []StagePolicy{{Name: "a"}, {Name: "b", RequiredAttestations: []string{"x"}}}}, // gate without validity
	}
	for i, cfg := range cases {
		if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("case %d: err = %v; want ErrInvalidConfig", i, err)
		}
	}
}
