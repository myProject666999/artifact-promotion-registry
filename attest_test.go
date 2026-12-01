package registry

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestAttestUnknownDigest(t *testing.T) {
	r, _ := newTest(t)
	if err := r.Attest("ghost", "scan", "alice", baseTime()); err == nil {
		t.Fatal("expected error attesting unknown digest")
	}
}

// TestNoPayloadRecorded asserts that nothing resembling payload content ends
// up in the journal, the audit trail or the view. The public API has no
// payload parameter at all; this test also guards the serialized journal.
func TestNoPayloadRecorded(t *testing.T) {
	path := tempJournal(t)
	clk := &testClock{t: baseTime()}
	r := newTestAt(t, path, clk)
	mustNoErr(t, r.Register("d", "v", nil), "register")
	mustNoErr(t, r.Attest("d", "scan", "alice", baseTime()), "attest")
	payload := "SIGNATURE-MATERIAL-DO-NOT-PERSIST"
	mustNoErr(t, r.Close(), "close")

	data := readFile(t, path)
	if strings.Contains(string(data), payload) {
		t.Fatal("payload leaked into journal")
	}
	for _, e := range r.Audit() {
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), payload) {
			t.Fatal("payload leaked into audit")
		}
	}
	// Journal records carry only attester, kind, issued_at.
	if !strings.Contains(string(data), `"attester":"alice"`) {
		t.Fatal("attester identity missing from journal")
	}
	if !strings.Contains(string(data), `"kind":"scan"`) {
		t.Fatal("attestation kind missing from journal")
	}
	if !strings.Contains(string(data), `"issued_at":0`) {
		t.Fatal("issue time missing from journal")
	}
}

func TestAttestationView(t *testing.T) {
	r, _ := newTest(t)
	mustNoErr(t, r.Register("d", "v", nil), "register")
	mustNoErr(t, r.Attest("d", "scan", "alice", time.Unix(100, 0)), "scan")
	v, ok := r.StageDigest("dev", "d")
	if !ok || len(v.Attestations) != 1 {
		t.Fatalf("view = %+v", v)
	}
	a := v.Attestations[0]
	if a.Kind != "scan" || a.Attester != "alice" || !a.IssuedAt.Equal(time.Unix(100, 0)) {
		t.Fatalf("attestation = %+v", a)
	}
}

func TestAuditRecordsAttesterKindTime(t *testing.T) {
	r, _ := newTest(t)
	mustNoErr(t, r.Register("d", "v", nil), "register")
	mustNoErr(t, r.Attest("d", "sbom", "bob", time.Unix(42, 0)), "attest")
	var found bool
	for _, e := range r.Audit() {
		if e.Action == opAttest {
			found = true
			if e.Attester != "bob" || e.Kind != "sbom" || !e.IssuedAt.Equal(time.Unix(42, 0)) {
				t.Fatalf("audit row = %+v", e)
			}
		}
	}
	if !found {
		t.Fatal("no attest audit row")
	}
}
