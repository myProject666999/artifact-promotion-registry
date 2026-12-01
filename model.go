package registry

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// journalRecord is one durable fact. Every successful mutating call appends
// exactly one record before its effect becomes visible in memory; replaying
// the records in order rebuilds the same state. All timestamps are Unix
// seconds so replay is exact.
type journalRecord struct {
	Seq      int64    `json:"seq"`
	Op       string   `json:"op"`
	At       int64    `json:"at"`
	Stage    string   `json:"stage,omitempty"`
	From     string   `json:"from,omitempty"`
	To       string   `json:"to,omitempty"`
	Digest   string   `json:"digest,omitempty"`
	Tag      string   `json:"tag,omitempty"`
	Children []string `json:"children,omitempty"`
	Kind     string   `json:"kind,omitempty"`
	Attester string   `json:"attester,omitempty"`
	IssuedAt int64    `json:"issued_at"`
	Removed  []string `json:"removed,omitempty"`
}

// Record operation names. They are part of the on-disk format.
const (
	opRegister = "register"
	opTag      = "tag"
	opAttest   = "attest"
	opPromote  = "promote"
	opUntag    = "untag"
	opRetire   = "retire"
	opPrune    = "prune"
)

var errBadRecord = errors.New("registry: journal record is not valid in this state")

// attestation is metadata about one proof. There is deliberately no payload
// field: payloads can contain signature material and are out of scope.
type attestation struct {
	kind     string
	attester string
	issuedAt int64 // Unix seconds
	seq      int64 // registration order, used to break issue-time ties
}

// digestRecord is the per-stage record of a digest. A digest may have records
// in several stages; each is independent.
type digestRecord struct {
	digest   string
	children []string // direct children when the digest is a multi-arch index
	// unrefSince is when the record last became unreferenced in its stage, in
	// Unix seconds. It is meaningful only when unrefSet is true.
	unrefSince int64
	unrefSet   bool
	// promotedOut is set once the digest was promoted from this stage to the
	// next one. Such a record is never pruned: it is the source-side half of
	// the provenance chain.
	promotedOut bool
	// hadRef records whether the digest has ever been referenced in this
	// stage, by a tag or as the child of a live index. A record that lost its
	// last reference after having had one is detached: it is still retained
	// (and prunable) but is no longer a valid promotion source. A digest that
	// was registered without any tag and never referenced is not detached.
	hadRef bool
}

// detached reports whether the record is retained but no longer a promotion
// source: it was referenced at some point and has since lost every reference.
func (rec *digestRecord) detached() bool { return rec.hadRef && rec.unrefSet }

// stageState is the in-memory state of one stage.
type stageState struct {
	policy  StagePolicy
	records map[string]*digestRecord
	tags    map[string]string // tag -> digest
	retired map[string]string // retired tag -> digest it named when retired
}

func newStageState(p StagePolicy) *stageState {
	return &stageState{
		policy:  p,
		records: make(map[string]*digestRecord),
		tags:    make(map[string]string),
		retired: make(map[string]string),
	}
}

// referenced reports whether digest is still referenced in the stage, either
// by a tag or as a child of a live index. A record that is not referenced is
// on its retention clock.
func (s *stageState) referenced(digest string) bool {
	for _, d := range s.tags {
		if d == digest {
			return true
		}
	}
	for _, r := range s.records {
		for _, c := range r.children {
			if c == digest {
				return true
			}
		}
	}
	return false
}

// setTag points tag at digest and maintains retention clocks for both the new
// and (when the tag moved in a mutable stage) the previous digest.
func (s *stageState) setTag(tag, digest string, at int64) {
	old, had := s.tags[tag]
	s.tags[tag] = digest
	s.refreshUnref(digest, at)
	if had && old != digest {
		s.refreshUnref(old, at)
	}
}

// refreshUnref recomputes one record's retention clock. A referenced record
// has no clock; an unreferenced record keeps its earliest recent timestamp,
// and gets the current instant only when it has just lost its last reference.
func (s *stageState) refreshUnref(digest string, at int64) {
	r := s.records[digest]
	if r == nil {
		return
	}
	if s.referenced(digest) {
		r.unrefSet = false
		r.unrefSince = 0
		r.hadRef = true
		return
	}
	if !r.unrefSet {
		r.unrefSince = at
		r.unrefSet = true
	}
}

// ensureRecord returns the record for digest, creating it when absent. A newly
// created record starts as unreferenced; the caller refreshes it after the
// surrounding change has been applied.
func (s *stageState) ensureRecord(digest string, children []string, at int64) *digestRecord {
	if r, ok := s.records[digest]; ok {
		if len(children) > 0 {
			r.children = unionSorted(r.children, children)
		}
		return r
	}
	r := &digestRecord{digest: digest}
	if len(children) > 0 {
		r.children = append([]string(nil), children...)
		sort.Strings(r.children)
	}
	s.records[digest] = r
	return r
}

func unionSorted(a, b []string) []string {
	all := make([]string, 0, len(a)+len(b))
	all = append(all, a...)
	all = append(all, b...)
	sort.Strings(all)
	return dedupeSorted(all)
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Registry is the outward-facing type. Every exported method is safe for
// concurrent use: an internal mutex serializes all operations, which is what
// makes concurrent promotions to the same immutable tag resolve to exactly
// one winner.
type Registry struct {
	mu     sync.Mutex
	clock  Clock
	stages []*stageState
	index  map[string]int
	atts   map[string][]attestation // digest -> attestations, registration order
	audit  []AuditEntry
	next   int64
	jrnl   *journal
}

func (r *Registry) stage(name string) (*stageState, bool) {
	i, ok := r.index[name]
	if !ok {
		return nil, false
	}
	return r.stages[i], true
}

func (r *Registry) existsAnywhere(digest string) bool {
	for _, s := range r.stages {
		if _, ok := s.records[digest]; ok {
			return true
		}
	}
	return false
}

// apply performs the in-memory effect of one record. It is used both by live
// operations (after the record has been appended) and by replay. Any error
// means the record is semantically inconsistent with the state built by the
// records before it.
func (r *Registry) apply(rec journalRecord) error {
	at := rec.At
	switch rec.Op {
	case opRegister:
		s, ok := r.stage(rec.Stage)
		if !ok || rec.Digest == "" {
			return errBadRecord
		}
		s.ensureRecord(rec.Digest, rec.Children, at)
		for _, c := range rec.Children {
			s.ensureRecord(c, nil, at)
		}
		if rec.Tag != "" {
			s.setTag(rec.Tag, rec.Digest, at)
		}
		s.refreshUnref(rec.Digest, at)
		for _, c := range s.records[rec.Digest].children {
			s.refreshUnref(c, at)
		}
		r.audit = append(r.audit, AuditEntry{
			Seq: rec.Seq, Action: opRegister, At: time.Unix(at, 0).UTC(),
			Stage: rec.Stage, Digest: rec.Digest, Tag: rec.Tag,
			Children: append([]string(nil), rec.Children...),
		})

	case opTag:
		s, ok := r.stage(rec.Stage)
		if !ok || rec.Digest == "" || rec.Tag == "" {
			return errBadRecord
		}
		if _, ok := s.records[rec.Digest]; !ok {
			return errBadRecord
		}
		s.setTag(rec.Tag, rec.Digest, at)
		r.audit = append(r.audit, AuditEntry{
			Seq: rec.Seq, Action: opTag, At: time.Unix(at, 0).UTC(),
			Stage: rec.Stage, Digest: rec.Digest, Tag: rec.Tag,
		})

	case opAttest:
		if rec.Digest == "" || rec.Kind == "" || rec.Attester == "" {
			return errBadRecord
		}
		if !r.existsAnywhere(rec.Digest) {
			return errBadRecord
		}
		r.atts[rec.Digest] = append(r.atts[rec.Digest], attestation{
			kind: rec.Kind, attester: rec.Attester, issuedAt: rec.IssuedAt, seq: rec.Seq,
		})
		r.audit = append(r.audit, AuditEntry{
			Seq: rec.Seq, Action: opAttest, At: time.Unix(at, 0).UTC(),
			Digest: rec.Digest, Kind: rec.Kind, Attester: rec.Attester,
			IssuedAt: time.Unix(rec.IssuedAt, 0).UTC(),
		})

	case opPromote:
		fromI, okFrom := r.index[rec.From]
		toI, okTo := r.index[rec.To]
		if !okFrom || !okTo || toI != fromI+1 || rec.Digest == "" {
			return errBadRecord
		}
		src, dst := r.stages[fromI], r.stages[toI]
		if _, ok := src.records[rec.Digest]; !ok {
			return errBadRecord
		}
		for _, c := range rec.Children {
			if _, ok := src.records[c]; !ok {
				return errBadRecord
			}
		}
		dst.ensureRecord(rec.Digest, rec.Children, at)
		for _, c := range rec.Children {
			dst.ensureRecord(c, nil, at)
		}
		if rec.Tag != "" {
			dst.setTag(rec.Tag, rec.Digest, at)
		}
		src.records[rec.Digest].promotedOut = true
		for _, c := range rec.Children {
			src.records[c].promotedOut = true
		}
		dst.refreshUnref(rec.Digest, at)
		for _, c := range rec.Children {
			dst.refreshUnref(c, at)
		}
		r.audit = append(r.audit, AuditEntry{
			Seq: rec.Seq, Action: opPromote, At: time.Unix(at, 0).UTC(),
			From: rec.From, To: rec.To, Digest: rec.Digest, Tag: rec.Tag,
			Children: append([]string(nil), rec.Children...),
		})

	case opUntag, opRetire:
		s, ok := r.stage(rec.Stage)
		if !ok || rec.Tag == "" {
			return errBadRecord
		}
		old, ok := s.tags[rec.Tag]
		if !ok {
			return errBadRecord
		}
		if rec.Digest != "" && rec.Digest != old {
			return errBadRecord
		}
		delete(s.tags, rec.Tag)
		if rec.Op == opRetire {
			s.retired[rec.Tag] = old
		}
		s.refreshUnref(old, at)
		r.audit = append(r.audit, AuditEntry{
			Seq: rec.Seq, Action: rec.Op, At: time.Unix(at, 0).UTC(),
			Stage: rec.Stage, Digest: old, Tag: rec.Tag,
		})

	case opPrune:
		s, ok := r.stage(rec.Stage)
		if !ok {
			return errBadRecord
		}
		for _, d := range rec.Removed {
			if _, ok := s.records[d]; !ok {
				return errBadRecord
			}
		}
		for _, d := range rec.Removed {
			delete(s.records, d)
		}
		// A removed index releases its children. Every remaining record is
		// refreshed at the prune instant: a child that just lost its last
		// index reference starts its own clock now, not at any earlier time.
		for d := range s.records {
			s.refreshUnref(d, at)
		}
		for _, d := range rec.Removed {
			if !r.existsAnywhere(d) {
				delete(r.atts, d)
			}
		}
		r.audit = append(r.audit, AuditEntry{
			Seq: rec.Seq, Action: opPrune, At: time.Unix(at, 0).UTC(),
			Stage: rec.Stage, Removed: append([]string(nil), rec.Removed...),
		})

	default:
		return errBadRecord
	}
	return nil
}

// commit appends a record and then applies it. The write-ahead order is
// deliberate: an operation is durable before it is visible. If applying
// somehow fails, the journal is rolled back to the pre-record offset so it
// cannot poison a later replay.
func (r *Registry) commit(rec journalRecord) error {
	rec.Seq = r.next
	off, err := r.jrnl.append(rec)
	if err != nil {
		return err
	}
	if err := r.apply(rec); err != nil {
		r.jrnl.truncate(off)
		return fmt.Errorf("registry: internal apply failure: %w", err)
	}
	r.next++
	return nil
}
