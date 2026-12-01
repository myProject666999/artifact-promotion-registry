package registry

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Sentinel errors. Every operation returns an error that wraps exactly one of
// these, so callers can classify failures with errors.Is.
var (
	// ErrInvalidConfig is returned by New for malformed configuration.
	ErrInvalidConfig = errors.New("registry: invalid configuration")

	// ErrInvalidArgument is returned when an operation is called with a
	// malformed argument (empty digest, empty tag, ...).
	ErrInvalidArgument = errors.New("registry: invalid argument")

	// ErrUnknownStage is returned when an operation names a stage that is not
	// in the configured ordered stage list.
	ErrUnknownStage = errors.New("registry: unknown stage")

	// ErrUnknownDigest is returned when an operation references a digest that
	// has never been registered in any stage.
	ErrUnknownDigest = errors.New("registry: unknown digest")

	// ErrTagNotFound is returned when deleting a tag that does not exist.
	ErrTagNotFound = errors.New("registry: tag not found")

	// ErrStageNotAdjacent is returned when a promotion does not target the
	// stage immediately after the source stage.
	ErrStageNotAdjacent = errors.New("registry: stages are not adjacent")

	// ErrDigestNotInSource is returned when the digest being promoted, or one
	// of the children of an index being promoted, is not present in the source
	// stage.
	ErrDigestNotInSource = errors.New("registry: digest is not present in the source stage")

	// ErrTagImmutable is returned when a tag in an immutable stage already
	// points at a different digest. Re-pointing a tag at the digest it already
	// names is an idempotent success instead.
	ErrTagImmutable = errors.New("registry: tag is immutable in this stage")

	// ErrTagRetired is returned when a retired tag name is used again, even
	// for the digest it used to name. A retired name is a permanent tombstone
	// in that stage.
	ErrTagRetired = errors.New("registry: tag has been retired")

	// ErrGateFailed is returned when a promotion gate rejects one or more
	// digests. The concrete error is *GateError, which lists every problem.
	ErrGateFailed = errors.New("registry: promotion gate rejected the digest")

	// ErrVersionTooHigh is returned when the journal header declares a version
	// newer than this package understands. The file is left untouched.
	ErrVersionTooHigh = errors.New("registry: journal version is newer than supported")

	// ErrCorruptLog is returned when the journal header is present but not
	// recognisable. A damaged record in the middle of the log is not an error:
	// reading simply stops there and the preceding records remain valid.
	ErrCorruptLog = errors.New("registry: journal is corrupt or not a registry journal")
)

// GateReason explains why a digest failed the promotion gate.
type GateReason string

const (
	// GateMissing means no usable attestation of the required kind exists.
	GateMissing GateReason = "missing"
	// GateExpired means the newest attestation of the required kind has
	// reached or passed its expiry instant.
	GateExpired GateReason = "expired"
)

// GateProblem is one failed requirement. It never contains attestation
// payload bytes: only the digest, the attestation kind, the reason and the
// expiry instant that was compared.
type GateProblem struct {
	Digest    string
	Kind      string
	Reason    GateReason
	ExpiresAt time.Time // zero for GateMissing
}

// GateError reports every requirement that failed for a promotion attempt.
// All problems are reported at once; the operation makes no changes.
type GateError struct {
	// To is the target stage that rejected the promotion.
	To string
	// Problems are sorted by digest and then kind.
	Problems []GateProblem
}

// Error implements error.
func (e *GateError) Error() string {
	parts := make([]string, 0, len(e.Problems))
	for _, p := range e.Problems {
		if p.Reason == GateExpired {
			parts = append(parts, fmt.Sprintf("digest %q: %s attestation expired at %s",
				p.Digest, p.Kind, p.ExpiresAt.UTC().Format(time.RFC3339)))
		} else {
			parts = append(parts, fmt.Sprintf("digest %q: missing %s attestation", p.Digest, p.Kind))
		}
	}
	return fmt.Sprintf("registry: promotion to %q rejected: %s", e.To, strings.Join(parts, "; "))
}

// Is makes errors.Is(err, ErrGateFailed) true for every GateError.
func (e *GateError) Is(target error) bool { return target == ErrGateFailed }

// Missing reports whether any failure is of the given kind for the given
// digest. It is a convenience for tests and callers building diagnostics.
func (e *GateError) Missing(digest, kind string) bool {
	for _, p := range e.Problems {
		if p.Digest == digest && p.Kind == kind && p.Reason == GateMissing {
			return true
		}
	}
	return false
}

// Expired reports whether any failure is an expiry for the given digest and
// kind.
func (e *GateError) Expired(digest, kind string) bool {
	for _, p := range e.Problems {
		if p.Digest == digest && p.Kind == kind && p.Reason == GateExpired {
			return true
		}
	}
	return false
}

// SourceError names the digest that was absent from the source stage. It
// wraps ErrDigestNotInSource.
type SourceError struct {
	Stage  string
	Digest string
}

// Error implements error.
func (e *SourceError) Error() string {
	return fmt.Sprintf("registry: digest %q is not present in source stage %q", e.Digest, e.Stage)
}

// Is makes errors.Is(err, ErrDigestNotInSource) true.
func (e *SourceError) Is(target error) bool { return target == ErrDigestNotInSource }

// sortGateProblems gives errors a deterministic order independent of map
// iteration.
func sortGateProblems(ps []GateProblem) {
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].Digest != ps[j].Digest {
			return ps[i].Digest < ps[j].Digest
		}
		return ps[i].Kind < ps[j].Kind
	})
}
