// Package registry maintains the metadata index of an artifact repository:
// the digests known to each ordered stage, the tags that point at them, the
// attestations recorded for them, an append-only journal and an audit trail.
//
// The library deliberately does not store artifact content and does not
// perform content garbage collection. It also never stores attestation
// payloads, which may contain signature material; only the kind, the attester
// identity and the issue time are recorded.
package registry

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// New opens (or creates) the journal described by cfg and replays it.
//
// A journal whose header declares a version newer than this package supports
// makes New fail with ErrVersionTooHigh and leaves the file untouched. A log
// with a damaged or truncated tail loses only the records after the last
// intact one; those records are discarded and the surviving records are
// replayed.
func New(cfg Config) (*Registry, error) {
	cfg, err := validateConfig(cfg)
	if err != nil {
		return nil, err
	}
	r := &Registry{
		clock: cfg.Clock,
		index: make(map[string]int, len(cfg.Stages)),
		atts:  make(map[string][]attestation),
	}
	for i, p := range cfg.Stages {
		r.stages = append(r.stages, newStageState(p))
		r.index[p.Name] = i
	}
	j, recs, err := openJournal(cfg.Path)
	if err != nil {
		return nil, err
	}
	r.jrnl = j
	for _, rec := range recs {
		if rec.Seq != r.next {
			j.close()
			return nil, fmt.Errorf("%w: journal record sequence gap at %d", ErrCorruptLog, rec.Seq)
		}
		if err := r.apply(rec); err != nil {
			j.close()
			return nil, fmt.Errorf("%w: record %d: %v", ErrCorruptLog, rec.Seq, err)
		}
		r.next++
	}
	return r, nil
}

// Close releases the journal file. The Registry must not be used afterwards.
func (r *Registry) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.jrnl.close()
}

// EntryStage returns the name of the stage where Register places artifacts.
func (r *Registry) EntryStage() string { return r.stages[0].policy.Name }

// StageNames returns the configured stage order.
func (r *Registry) StageNames() []string {
	out := make([]string, len(r.stages))
	for i, s := range r.stages {
		out[i] = s.policy.Name
	}
	return out
}

func (r *Registry) now() int64 { return r.clock.Now().Unix() }

// Register adds digest to the entry stage. tag, when non-empty, is attached to
// it. children, when non-empty, mark digest as a multi-architecture index and
// are recorded as child digests in the same record, so the index and its
// child list become visible atomically.
//
// Register is an upsert: re-registering a digest unions the child list and
// (in the mutable entry stage) applies the tag, writing a new record only when
// something actually changes. This makes it safe to call Register on a digest
// that first appeared as somebody else's child.
func (r *Registry) Register(digest, tag string, children []string) error {
	if strings.TrimSpace(digest) == "" {
		return fmt.Errorf("%w: digest is empty", ErrInvalidArgument)
	}
	kids, err := normalizeChildren(digest, children)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	entry := r.stages[0]
	at := r.now()

	existing, had := entry.records[digest]
	merged := kids
	if had {
		merged = unionSorted(existing.children, kids)
	}
	curTag, tagged := entry.tags[tag]
	tagChange := tag != "" && (!tagged || curTag != digest)
	childrenChange := !had || !equalStrings(merged, existing.children)
	if had && !childrenChange && !tagChange {
		return nil
	}
	rec := journalRecord{
		Op:       opRegister,
		At:       at,
		Stage:    entry.policy.Name,
		Digest:   digest,
		Children: merged,
	}
	if tagChange || (!had && tag != "") {
		rec.Tag = tag
	}
	return r.commit(rec)
}

// Attest records that attester vouches for digest with an attestation of the
// given kind, issued at issuedAt. Only metadata is stored; any payload is out
// of scope by design.
func (r *Registry) Attest(digest, kind, attester string, issuedAt time.Time) error {
	if strings.TrimSpace(digest) == "" || strings.TrimSpace(kind) == "" || strings.TrimSpace(attester) == "" {
		return fmt.Errorf("%w: digest, kind and attester are required", ErrInvalidArgument)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.existsAnywhere(digest) {
		return fmt.Errorf("%w: %q", ErrUnknownDigest, digest)
	}
	return r.commit(journalRecord{
		Op:       opAttest,
		At:       r.now(),
		Digest:   digest,
		Kind:     kind,
		Attester: attester,
		IssuedAt: normalizeTime(issuedAt).Unix(),
	})
}

// SetTag points tag at digest within stage.
//
// In a mutable stage the tag may move. In an immutable stage a tag that
// already names a different digest cannot be moved (ErrTagImmutable), while
// re-setting it to the digest it already names succeeds without writing a
// record. A retired tag name can never be used again in its stage
// (ErrTagRetired), not even for the digest it used to name.
func (r *Registry) SetTag(stage, tag, digest string) error {
	if strings.TrimSpace(tag) == "" || strings.TrimSpace(digest) == "" {
		return fmt.Errorf("%w: tag and digest are required", ErrInvalidArgument)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.stage(stage)
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownStage, stage)
	}
	if _, retired := s.retired[tag]; retired {
		return fmt.Errorf("%w: tag %q in stage %q", ErrTagRetired, tag, stage)
	}
	if _, ok := s.records[digest]; !ok {
		return fmt.Errorf("%w: %q", ErrUnknownDigest, digest)
	}
	cur, exists := s.tags[tag]
	if exists && cur == digest {
		return nil // idempotent, no record
	}
	if exists && s.policy.Immutable {
		return fmt.Errorf("%w: tag %q in stage %q already names %q", ErrTagImmutable, tag, stage, cur)
	}
	return r.commit(journalRecord{
		Op:     opTag,
		At:     r.now(),
		Stage:  stage,
		Digest: digest,
		Tag:    tag,
	})
}

// DeleteTag removes tag from stage.
//
// In a mutable stage the tag simply disappears and no tombstone remains. In an
// immutable stage deletion is a retirement: an audit row is written and the
// name becomes a permanent tombstone in that stage, so it can never point at
// any digest again, including the one it just named.
func (r *Registry) DeleteTag(stage, tag string) error {
	if strings.TrimSpace(tag) == "" {
		return fmt.Errorf("%w: tag is required", ErrInvalidArgument)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.stage(stage)
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownStage, stage)
	}
	if old, retired := s.retired[tag]; retired {
		return fmt.Errorf("%w: tag %q in stage %q was retired from %q", ErrTagRetired, tag, stage, old)
	}
	if _, ok := s.tags[tag]; !ok {
		return fmt.Errorf("%w: tag %q in stage %q", ErrTagNotFound, tag, stage)
	}
	op := opUntag
	if s.policy.Immutable {
		op = opRetire
	}
	return r.commit(journalRecord{
		Op:    op,
		At:    r.now(),
		Stage: stage,
		Tag:   tag,
	})
}

// Promote moves digest from stage to the next configured stage.
//
// The stages must be adjacent (ErrStageNotAdjacent). The digest must be
// referenced in the source stage, by a tag or as the child of an index in that
// stage; an untagged record that is merely being retained for its deletion
// window is not a promotion source (ErrDigestNotInSource).
//
// If digest is an index, its direct children are promoted in the same single
// journal record, so the whole set becomes visible together or not at all. The
// gate is evaluated independently for the index and for every child: a child
// with a missing or expired attestation fails the whole promotion and leaves
// no record behind.
//
// tag, when non-empty, is attached in the target stage under the immutability
// and retirement rules of SetTag.
func (r *Registry) Promote(from, to, digest, tag string) error {
	if strings.TrimSpace(digest) == "" {
		return fmt.Errorf("%w: digest is required", ErrInvalidArgument)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	fi, ok := r.index[from]
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownStage, from)
	}
	ti, ok := r.index[to]
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownStage, to)
	}
	if ti != fi+1 {
		return fmt.Errorf("%w: %q -> %q", ErrStageNotAdjacent, from, to)
	}
	src, dst := r.stages[fi], r.stages[ti]

	rec, ok := src.records[digest]
	if !ok || rec.detached() {
		return &SourceError{Stage: from, Digest: digest}
	}
	children := append([]string(nil), rec.children...)
	for _, c := range children {
		cr, ok := src.records[c]
		if !ok || cr.detached() {
			return &SourceError{Stage: from, Digest: c}
		}
	}

	if tag != "" {
		if _, retired := dst.retired[tag]; retired {
			return fmt.Errorf("%w: tag %q in stage %q", ErrTagRetired, tag, to)
		}
		if cur, exists := dst.tags[tag]; exists && cur != digest && dst.policy.Immutable {
			return fmt.Errorf("%w: tag %q in stage %q already names %q", ErrTagImmutable, tag, to, cur)
		}
	}

	now := r.now()

	// Already admitted: every digest is already present in the target stage,
	// so the gate protects nothing new and is not re-evaluated. Retrying with
	// the same tag is a no-op; a different tag is an ordinary tag assignment.
	if _, exists := dst.records[digest]; exists {
		allChildren := true
		for _, c := range children {
			if _, ok := dst.records[c]; !ok {
				allChildren = false
				break
			}
		}
		if allChildren {
			if tag == "" || dst.tags[tag] == digest {
				return nil
			}
			return r.commit(journalRecord{
				Op:     opTag,
				At:     now,
				Stage:  to,
				Digest: digest,
				Tag:    tag,
			})
		}
	}

	if err := r.checkGate(dst.policy, append([]string{digest}, children...), now); err != nil {
		return err
	}

	return r.commit(journalRecord{
		Op:       opPromote,
		At:       now,
		From:     from,
		To:       to,
		Digest:   digest,
		Tag:      tag,
		Children: children,
	})
}

// checkGate verifies every required attestation kind for every digest in
// digests against policy. The newest attestation (by issue time, ties broken
// by registration order) is the only one considered; it is valid while
// issued + validity > now, so the exact expiry instant is already expired.
func (r *Registry) checkGate(policy StagePolicy, digests []string, now int64) error {
	if len(policy.RequiredAttestations) == 0 {
		return nil
	}
	validity := int64(policy.AttestationValidity / time.Second)
	var problems []GateProblem
	for _, d := range digests {
		for _, kind := range policy.RequiredAttestations {
			att, ok := r.newestAttestation(d, kind)
			if !ok {
				problems = append(problems, GateProblem{Digest: d, Kind: kind, Reason: GateMissing})
				continue
			}
			expires := att.issuedAt + validity
			if now >= expires {
				problems = append(problems, GateProblem{
					Digest: d, Kind: kind, Reason: GateExpired,
					ExpiresAt: time.Unix(expires, 0).UTC(),
				})
			}
		}
	}
	if len(problems) == 0 {
		return nil
	}
	sortGateProblems(problems)
	return &GateError{To: policy.Name, Problems: problems}
}

func (r *Registry) newestAttestation(digest, kind string) (attestation, bool) {
	list := r.atts[digest]
	best := -1
	for i := range list {
		if list[i].kind != kind {
			continue
		}
		if best < 0 || list[i].issuedAt > list[best].issuedAt ||
			(list[i].issuedAt == list[best].issuedAt && list[i].seq > list[best].seq) {
			best = i
		}
	}
	if best < 0 {
		return attestation{}, false
	}
	return list[best], true
}

// Prune removes every digest in stage that simultaneously:
//
//   - is not named by any tag in the stage;
//   - is not the child of any index that still exists in the stage;
//   - has been unreferenced for at least the stage retention (a digest that
//     never had a tag counts from its registration; one that did, from the
//     instant its last reference disappeared);
//   - was never promoted to a later stage. Promoted records are permanent in
//     their source stage so the provenance chain is never broken.
//
// A retention of zero disables pruning for the stage. Removal of an index does
// not cascade: its children lose their index reference at the prune instant
// and can only be removed by a later call, once their own retention has
// elapsed. The report is empty when nothing qualifies and no record is
// written.
func (r *Registry) Prune(stage string) (PruneReport, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.stage(stage)
	if !ok {
		return PruneReport{}, fmt.Errorf("%w: %q", ErrUnknownStage, stage)
	}
	now := r.now()
	report := PruneReport{Stage: stage, At: time.Unix(now, 0).UTC()}
	if s.policy.Retention <= 0 {
		return report, nil
	}
	retention := int64(s.policy.Retention / time.Second)
	var removable []string
	for d, rec := range s.records {
		if rec.promotedOut || !rec.unrefSet || s.referenced(d) {
			continue
		}
		if now-rec.unrefSince >= retention {
			removable = append(removable, d)
		}
	}
	if len(removable) == 0 {
		return report, nil
	}
	sort.Strings(removable)
	if err := r.commit(journalRecord{
		Op:      opPrune,
		At:      now,
		Stage:   stage,
		Removed: removable,
	}); err != nil {
		return PruneReport{}, err
	}
	report.Removed = removable
	return report, nil
}

// View returns a deterministic snapshot of the whole registry.
func (r *Registry) View() View {
	r.mu.Lock()
	defer r.mu.Unlock()
	v := View{Stages: make([]StageView, 0, len(r.stages))}
	for _, s := range r.stages {
		sv := StageView{
			Name:        s.policy.Name,
			Immutable:   s.policy.Immutable,
			Retention:   s.policy.Retention,
			Tags:        make(map[string]string, len(s.tags)),
			RetiredTags: make(map[string]string, len(s.retired)),
			Digests:     make([]DigestView, 0, len(s.records)),
		}
		for t, d := range s.tags {
			sv.Tags[t] = d
		}
		for t, d := range s.retired {
			sv.RetiredTags[t] = d
		}
		digests := make([]string, 0, len(s.records))
		for d := range s.records {
			digests = append(digests, d)
		}
		sort.Strings(digests)
		for _, d := range digests {
			rec := s.records[d]
			dv := DigestView{
				Digest:      d,
				Children:    append([]string(nil), rec.children...),
				PromotedOut: rec.promotedOut,
			}
			for t, td := range s.tags {
				if td == d {
					dv.Tags = append(dv.Tags, t)
				}
			}
			sort.Strings(dv.Tags)
			if rec.unrefSet {
				ts := time.Unix(rec.unrefSince, 0).UTC()
				dv.UnreferencedSince = &ts
			}
			for _, a := range r.atts[d] {
				dv.Attestations = append(dv.Attestations, AttestationInfo{
					Kind: a.kind, Attester: a.attester, IssuedAt: time.Unix(a.issuedAt, 0).UTC(),
				})
			}
			sort.SliceStable(dv.Attestations, func(i, j int) bool {
				if dv.Attestations[i].Kind != dv.Attestations[j].Kind {
					return dv.Attestations[i].Kind < dv.Attestations[j].Kind
				}
				return dv.Attestations[i].IssuedAt.Before(dv.Attestations[j].IssuedAt)
			})
			sv.Digests = append(sv.Digests, dv)
		}
		v.Stages = append(v.Stages, sv)
	}
	return v
}

// StageDigest returns the view of one digest in one stage, reporting false
// when the record is absent.
func (r *Registry) StageDigest(stage, digest string) (DigestView, bool) {
	v := r.View()
	for _, sv := range v.Stages {
		if sv.Name != stage {
			continue
		}
		for _, dv := range sv.Digests {
			if dv.Digest == digest {
				return dv, true
			}
		}
	}
	return DigestView{}, false
}

// HasTag reports the digest named by tag in stage.
func (r *Registry) HasTag(stage, tag string) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.stage(stage)
	if !ok {
		return "", false
	}
	d, ok := s.tags[tag]
	return d, ok
}

// IsRetired reports whether tag has been retired in stage.
func (r *Registry) IsRetired(stage, tag string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.stage(stage)
	if !ok {
		return false
	}
	_, ok = s.retired[tag]
	return ok
}
