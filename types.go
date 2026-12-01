package registry

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// StagePolicy is the per-stage configuration. Stages are ordered; the first
// configured stage is the entry stage where artifacts are registered.
type StagePolicy struct {
	// Name is the unique stage name, for example "dev", "staging" or "prod".
	Name string

	// Immutable forbids moving a tag to a different digest. Deleting a tag in
	// an immutable stage is a retirement: the name becomes a permanent
	// tombstone in that stage.
	Immutable bool

	// RequiredAttestations lists the attestation kinds that must exist and be
	// valid before a digest may be promoted into this stage. Each digest is
	// checked independently.
	RequiredAttestations []string

	// AttestationValidity is how long an attestation of a required kind stays
	// valid after its issue time. An attestation is valid while
	// issued+validity > now; at the exact expiry instant it is already
	// expired. A zero value is only allowed when RequiredAttestations is empty.
	AttestationValidity time.Duration

	// Retention is how long a digest that has become unreferenced in this
	// stage is kept before Prune may remove it. Zero disables pruning for the
	// stage entirely. A digest becomes removable at exactly
	// unreferencedSince+Retention.
	Retention time.Duration
}

// Config configures a Registry.
type Config struct {
	// Path is the journal file. It is created when missing. An empty Path
	// keeps the journal in memory only; all operations still behave the same
	// for the lifetime of the process, but nothing survives a restart.
	Path string

	// Clock is the only source of time. Required.
	Clock Clock

	// Stages is the ordered stage list. Required; at least one stage. The
	// first stage must be mutable and must not require attestations, because
	// registration is not gated.
	Stages []StagePolicy
}

// AttestationInfo is one attestation as exposed to callers. The library never
// stores or returns an attestation payload: payloads may contain signature
// material and are deliberately out of scope.
type AttestationInfo struct {
	Kind     string    `json:"kind"`
	Attester string    `json:"attester"`
	IssuedAt time.Time `json:"issued_at"`
}

// DigestView is the observable state of one digest in one stage.
type DigestView struct {
	Digest string `json:"digest"`
	// Children is the digest's child list when it is a multi-arch index.
	Children []string `json:"children,omitempty"`
	// Tags are the tag names in this stage that point at the digest.
	Tags []string `json:"tags,omitempty"`
	// Attestations lists every attestation registered for the digest. It is
	// metadata only and carries no payload.
	Attestations []AttestationInfo `json:"attestations,omitempty"`
	// UnreferencedSince is the instant from which the retention clock runs,
	// or nil while the digest is referenced (by a tag or by an index in the
	// same stage).
	UnreferencedSince *time.Time `json:"unreferenced_since,omitempty"`
	// PromotedOut reports whether this record was promoted from this stage to
	// a later one. Such a record is kept forever in the source stage to
	// preserve the provenance chain.
	PromotedOut bool `json:"promoted_out,omitempty"`
}

// StageView is the observable state of one stage.
type StageView struct {
	Name      string            `json:"name"`
	Immutable bool              `json:"immutable"`
	Retention time.Duration     `json:"retention_ns"`
	Tags      map[string]string `json:"tags"`
	// RetiredTags maps a retired tag name to the digest it pointed at when it
	// was retired.
	RetiredTags map[string]string `json:"retired_tags,omitempty"`
	Digests     []DigestView      `json:"digests"`
}

// View is a deterministic snapshot of the whole registry.
type View struct {
	Stages []StageView `json:"stages"`
}

// PruneReport describes one Prune call.
type PruneReport struct {
	Stage string    `json:"stage"`
	At    time.Time `json:"at"`
	// Removed lists the digests removed by this call, sorted. Removal of an
	// index in one call does not cascade: its children merely lose their index
	// reference and start their own retention clock at At, so they can only be
	// removed by a later call.
	Removed []string `json:"removed,omitempty"`
}

// validateConfig checks a Config and returns a normalized copy.
func validateConfig(cfg Config) (Config, error) {
	if cfg.Clock == nil {
		return Config{}, fmt.Errorf("%w: Clock is required", ErrInvalidConfig)
	}
	if len(cfg.Stages) == 0 {
		return Config{}, fmt.Errorf("%w: at least one stage is required", ErrInvalidConfig)
	}
	seen := make(map[string]bool, len(cfg.Stages))
	out := make([]StagePolicy, len(cfg.Stages))
	for i, p := range cfg.Stages {
		if strings.TrimSpace(p.Name) == "" {
			return Config{}, fmt.Errorf("%w: stage %d has an empty name", ErrInvalidConfig, i)
		}
		if seen[p.Name] {
			return Config{}, fmt.Errorf("%w: duplicate stage %q", ErrInvalidConfig, p.Name)
		}
		seen[p.Name] = true
		if p.AttestationValidity < 0 {
			return Config{}, fmt.Errorf("%w: stage %q has negative attestation validity", ErrInvalidConfig, p.Name)
		}
		if p.Retention < 0 {
			return Config{}, fmt.Errorf("%w: stage %q has negative retention", ErrInvalidConfig, p.Name)
		}
		kinds := append([]string(nil), p.RequiredAttestations...)
		for _, k := range kinds {
			if strings.TrimSpace(k) == "" {
				return Config{}, fmt.Errorf("%w: stage %q has an empty required attestation kind", ErrInvalidConfig, p.Name)
			}
		}
		sort.Strings(kinds)
		kinds = dedupeSorted(kinds)
		p.RequiredAttestations = kinds
		if len(kinds) > 0 && p.AttestationValidity <= 0 {
			return Config{}, fmt.Errorf("%w: stage %q requires attestations but has non-positive validity",
				ErrInvalidConfig, p.Name)
		}
		out[i] = p
	}
	if out[0].Immutable {
		return Config{}, fmt.Errorf("%w: the entry stage %q must be mutable", ErrInvalidConfig, out[0].Name)
	}
	if len(out[0].RequiredAttestations) > 0 {
		return Config{}, fmt.Errorf("%w: the entry stage %q cannot require attestations at registration",
			ErrInvalidConfig, out[0].Name)
	}
	cfg.Stages = out
	return cfg, nil
}

func dedupeSorted(in []string) []string {
	if len(in) < 2 {
		return in
	}
	out := in[:1]
	for _, s := range in[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}

func normalizeChildren(digest string, children []string) ([]string, error) {
	out := make([]string, 0, len(children))
	for _, c := range children {
		if strings.TrimSpace(c) == "" {
			return nil, fmt.Errorf("%w: child digest is empty", ErrInvalidArgument)
		}
		if c == digest {
			return nil, fmt.Errorf("%w: digest %q lists itself as a child", ErrInvalidArgument, digest)
		}
		out = append(out, c)
	}
	sort.Strings(out)
	return dedupeSorted(out), nil
}
