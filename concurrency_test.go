package registry

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// fixedClock is safe for concurrent use and returns one instant.
type fixedClock struct{ unix int64 }

func (c fixedClock) Now() time.Time { return time.Unix(c.unix, 0).UTC() }

// barrier lets two goroutines meet before proceeding.
type barrier struct {
	ready chan struct{}
	open  chan struct{}
}

func newBarrier() *barrier {
	return &barrier{ready: make(chan struct{}, 2), open: make(chan struct{})}
}

func (b *barrier) wait() {
	b.ready <- struct{}{}
	<-b.open
}

// runPair starts fn0 and fn1, waits until both are parked at the barrier,
// then releases them together.
func runPair(b *barrier, fn0, fn1 func()) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); fn0() }()
	go func() { defer wg.Done(); fn1() }()
	<-b.ready
	<-b.ready
	close(b.open)
	wg.Wait()
}

func concurrentRegistry(t *testing.T) *Registry {
	t.Helper()
	clk := fixedClock{unix: 0}
	r, err := New(Config{
		Clock:  clk,
		Stages: testStages(),
	})
	mustNoErr(t, err, "New")
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func countPromotes(r *Registry) int {
	n := 0
	for _, e := range r.Audit() {
		if e.Action == opPromote {
			n++
		}
	}
	return n
}

// TestConcurrentPromoteSameTag: two different digests target the same
// immutable staging tag at once. Exactly one wins; the other gets
// ErrTagImmutable; exactly one promotion record is written.
func TestConcurrentPromoteSameTag(t *testing.T) {
	r := concurrentRegistry(t)
	mustNoErr(t, r.Register("d1", "dev-d1", nil), "register d1")
	mustNoErr(t, r.Register("d2", "dev-d2", nil), "register d2")
	attestBoth(t, r, "d1", baseTime())
	attestBoth(t, r, "d2", baseTime())

	b := newBarrier()
	var err1, err2 error
	runPair(b,
		func() {
			b.wait()
			err1 = r.Promote("dev", "staging", "d1", "v1")
		},
		func() {
			b.wait()
			err2 = r.Promote("dev", "staging", "d2", "v1")
		},
	)
	success := 0
	for _, e := range []error{err1, err2} {
		switch {
		case e == nil:
			success++
		case errors.Is(e, ErrTagImmutable):
		default:
			t.Fatalf("unexpected error: %v", e)
		}
	}
	if success != 1 {
		t.Fatalf("successes = %d; want exactly 1 (err1=%v err2=%v)", success, err1, err2)
	}
	if got := countPromotes(r); got != 1 {
		t.Fatalf("promotion records = %d; want 1", got)
	}
	winner, ok := r.HasTag("staging", "v1")
	if !ok {
		t.Fatal("staging v1 unset")
	}
	if winner != "d1" && winner != "d2" {
		t.Fatalf("winner = %q", winner)
	}
}

// TestConcurrentDeleteAndPromote: deleting the dev tag and promoting the same
// digest can interleave in either legal order. Whatever the order, staging
// holds the digest exactly when Promote reported success.
func TestConcurrentDeleteAndPromote(t *testing.T) {
	for i := 0; i < 200; i++ {
		r := concurrentRegistry(t)
		mustNoErr(t, r.Register("d", "dev-d", nil), "register")
		attestBoth(t, r, "d", baseTime())

		b := newBarrier()
		var promoteErr error
		runPair(b,
			func() {
				b.wait()
				promoteErr = r.Promote("dev", "staging", "d", "v1")
			},
			func() {
				b.wait()
				_ = r.DeleteTag("dev", "dev-d")
			},
		)
		_, inStaging := r.HasTag("staging", "v1")
		_, record := r.StageDigest("staging", "d")
		if promoteErr == nil {
			if !inStaging || !record {
				t.Fatalf("iter %d: promote succeeded but staging lacks the digest", i)
			}
		} else {
			if !errors.Is(promoteErr, ErrDigestNotInSource) {
				t.Fatalf("iter %d: promote err = %v; want ErrDigestNotInSource", i, promoteErr)
			}
			if inStaging || record {
				t.Fatalf("iter %d: promote failed but staging has the digest", i)
			}
		}
	}
}

// TestConcurrentDistinctTagsBothSucceed: contention only matters when the tag
// is shared; different tags must not block each other.
func TestConcurrentDistinctTagsBothSucceed(t *testing.T) {
	r := concurrentRegistry(t)
	mustNoErr(t, r.Register("d1", "dev-d1", nil), "register d1")
	mustNoErr(t, r.Register("d2", "dev-d2", nil), "register d2")
	attestBoth(t, r, "d1", baseTime())
	attestBoth(t, r, "d2", baseTime())

	b := newBarrier()
	var err1, err2 error
	runPair(b,
		func() { b.wait(); err1 = r.Promote("dev", "staging", "d1", "a") },
		func() { b.wait(); err2 = r.Promote("dev", "staging", "d2", "b") },
	)
	if err1 != nil || err2 != nil {
		t.Fatalf("distinct tags should both succeed: %v %v", err1, err2)
	}
}
