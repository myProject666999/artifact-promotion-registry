package registry

import "time"

// AuditEntry is one row in the in-memory audit trail, mirroring the set of
// journal records accepted since the Registry was opened. It records who
// attested to what, which tag changed, and which digests moved. It never
// records an attestation payload: payloads can carry signature material.
type AuditEntry struct {
	Seq      int64
	Action   string // register, tag, attest, promote, untag, retire, prune
	At       time.Time
	Stage    string
	From     string
	To       string
	Digest   string
	Tag      string
	Kind     string
	Attester string
	IssuedAt time.Time
	Children []string
	Removed  []string
}

// Audit returns a copy of the audit trail in append order.
func (r *Registry) Audit() []AuditEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]AuditEntry, len(r.audit))
	copy(out, r.audit)
	for i := range out {
		out[i].Children = append([]string(nil), out[i].Children...)
		out[i].Removed = append([]string(nil), out[i].Removed...)
	}
	return out
}
