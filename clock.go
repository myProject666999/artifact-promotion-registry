package registry

import "time"

// Clock is the only source of wall-clock time used by the library. Every
// timestamp in the journal, every retention decision and every attestation
// expiry check is derived from it, so tests are fully reproducible.
//
// Implementations must be safe for concurrent use when the Registry is used
// concurrently. The built-in clocks are.
type Clock interface {
	Now() time.Time
}

// StaticClock always returns the same instant.
type StaticClock struct{ T time.Time }

// Now returns the fixed instant truncated to whole seconds in UTC.
func (c StaticClock) Now() time.Time { return normalizeTime(c.T) }

// FuncClock adapts a function to the Clock interface.
type FuncClock func() time.Time

// Now calls the underlying function and truncates the result to whole
// seconds in UTC.
func (f FuncClock) Now() time.Time { return normalizeTime(f()) }

// SystemClock reads the real wall clock.
type SystemClock struct{}

// Now implements Clock.
func (SystemClock) Now() time.Time { return normalizeTime(time.Now()) }

// normalizeTime drops sub-second precision. The journal stores Unix seconds,
// so using the same granularity in memory keeps a replayed process identical
// to the one that wrote the journal.
func normalizeTime(t time.Time) time.Time {
	if t.IsZero() {
		return time.Time{}
	}
	return time.Unix(t.Unix(), 0).UTC()
}
