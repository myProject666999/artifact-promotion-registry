package registry

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildJournal(t *testing.T, path string) *testClock {
	t.Helper()
	clk := &testClock{t: baseTime()}
	r := newTestAt(t, path, clk)
	mustNoErr(t, r.Register("d1", "dev-d1", nil), "register d1")
	attestBoth(t, r, "d1", baseTime())
	mustNoErr(t, r.Promote("dev", "staging", "d1", "v1"), "promote d1")
	clk.Set(10)
	mustNoErr(t, r.Register("d2", "dev-d2", nil), "register d2")
	attestBoth(t, r, "d2", baseTime())
	mustNoErr(t, r.Promote("dev", "staging", "d2", "v2"), "promote d2")
	mustNoErr(t, r.Close(), "close")
	return clk
}

func TestJournalHeaderFormat(t *testing.T) {
	path := tempJournal(t)
	buildJournal(t, path)
	data, err := os.ReadFile(path)
	mustNoErr(t, err, "read")
	lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	if string(lines[0]) != "ARTIFACT-REGISTRY 1" {
		t.Fatalf("header = %q", lines[0])
	}
	for i, ln := range lines[1:] {
		if !bytes.Contains(ln, []byte("\t")) {
			t.Fatalf("record line %d lacks CRC separator: %q", i, ln)
		}
	}
}

func TestJournalReplayEqualsLive(t *testing.T) {
	path := tempJournal(t)
	clk := &testClock{t: baseTime()}
	r := newTestAt(t, path, clk)
	mustNoErr(t, r.Register("idx", "t", []string{"c1", "c2"}), "register")
	for _, d := range []string{"idx", "c1", "c2"} {
		attestBoth(t, r, d, baseTime())
	}
	mustNoErr(t, r.Promote("dev", "staging", "idx", "v1"), "promote")
	want := r.View()
	mustNoErr(t, r.Close(), "close")

	clk2 := &testClock{t: baseTime()}
	r2 := newTestAt(t, path, clk2)
	defer r2.Close()
	got := r2.View()
	if !viewsEqual(want, got) {
		t.Fatalf("replayed view differs\nwant %#v\ngot  %#v", want, got)
	}
}

// TestJournalTruncationAtEveryByte is the durability requirement: truncating
// a log of several promotion records at each byte position must replay to
// exactly the state produced by the intact records that remain.
func TestJournalTruncationAtEveryByte(t *testing.T) {
	path := tempJournal(t)
	buildJournal(t, path)
	full, err := os.ReadFile(path)
	mustNoErr(t, err, "read full")

	// Enumerate states produced by executing only a prefix of the complete
	// records. We compute these by replaying prefixes of lines.
	lineEnds := lineBoundaries(full)
	for cut := 0; cut <= len(full); cut++ {
		dir := t.TempDir()
		p := filepath.Join(dir, "journal.log")
		// Copy only the truncated prefix; pad with no newline beyond cut.
		seg := full[:cut]
		mustNoErr(t, os.WriteFile(p, seg, 0o644), "write segment")
		clk := &testClock{t: baseTime()}
		r := newTestAt(t, p, clk)

		// Number of complete records that survive this cut.
		complete := 0
		for _, end := range lineEnds {
			if end <= cut {
				complete++
			}
		}
		if complete == 0 {
			// Only records from the header can survive; hone in on truncation
			// inside the header being treated as empty.
			if len(r.Audit()) != 0 {
				t.Fatalf("cut=%d: expected empty state, got %d audit rows", cut, len(r.Audit()))
			}
		}
		// Replay the same prefix independently to derive the expected state.
		expected := expectedViewForCut(t, full, cut)
		if !viewsEqual(expected, r.View()) {
			t.Fatalf("cut=%d: state differs from complete-record replay", cut)
		}
		mustNoErr(t, r.Close(), "close")
	}
}

// expectedViewForCut builds the reference state by opening a journal that
// contains only the whole lines that end at or before cut. The truncated file
// under test must replay identically: stray trailing bytes carry no records.
func expectedViewForCut(t *testing.T, full []byte, cut int) View {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "ref.log")
	end := 0
	for {
		nl := bytes.IndexByte(full[end:], '\n')
		if nl < 0 {
			break
		}
		next := end + nl + 1
		if next > cut {
			break
		}
		end = next
	}
	seg := full[:end]
	mustNoErr(t, os.WriteFile(p, seg, 0o644), "write ref")
	clk := &testClock{t: baseTime()}
	r, err := New(Config{Path: p, Clock: clk, Stages: testStages()})
	mustNoErr(t, err, "open ref")
	defer r.Close()
	return r.View()
}

func lineBoundaries(data []byte) []int {
	var ends []int
	for i, b := range data {
		if b == '\n' {
			ends = append(ends, i+1)
		}
	}
	return ends
}

func TestJournalCorruptCRCRecordStops(t *testing.T) {
	path := tempJournal(t)
	buildJournal(t, path)
	full, _ := os.ReadFile(path)
	// Flip a byte inside the second record line (after header).
	idx := bytes.IndexByte(full, '\n') + 1
	if idx >= len(full) {
		t.Fatal("journal too short")
	}
	// Find a non-tab, non-newline byte in the second line to corrupt.
	corrupt := idx
	for corrupt < len(full) && (full[corrupt] == '\t' || full[corrupt] == '\n') {
		corrupt++
	}
	if corrupt >= len(full) {
		t.Fatal("no byte to corrupt")
	}
	full[corrupt] ^= 0xff
	mustNoErr(t, os.WriteFile(path, full, 0o644), "write corrupt")
	clk := &testClock{t: baseTime()}
	r := newTestAt(t, path, clk)
	defer r.Close()
	if len(r.Audit()) != 0 {
		t.Fatalf("expected state before corrupt record (0 rows), got %d", len(r.Audit()))
	}
}

func TestJournalMissingFinalNewlineDropped(t *testing.T) {
	path := tempJournal(t)
	buildJournal(t, path)
	full, _ := os.ReadFile(path)
	if full[len(full)-1] != '\n' {
		t.Fatal("journal should end with newline")
	}
	mustNoErr(t, os.WriteFile(path, full[:len(full)-1], 0o644), "strip newline")
	clk := &testClock{t: baseTime()}
	r := newTestAt(t, path, clk)
	defer r.Close()
	// The last record is dropped, leaving earlier ones.
	// Two promotions plus setup: the very last record is the d2 promotion.
	if stageHas(r, "staging", "d2") {
		t.Fatal("record without trailing newline must be ignored")
	}
	if !stageHas(r, "staging", "d1") {
		t.Fatal("earlier complete records must survive")
	}
}

func TestJournalVersionTooHighUntouched(t *testing.T) {
	path := tempJournal(t)
	content := "ARTIFACT-REGISTRY 99\n{\"seq\":0}\t00000000\n"
	mustNoErr(t, os.WriteFile(path, []byte(content), 0o644), "write future log")
	clk := &testClock{t: baseTime()}
	_, err := New(Config{Path: path, Clock: clk, Stages: testStages()})
	if !errors.Is(err, ErrVersionTooHigh) {
		t.Fatalf("err = %v; want ErrVersionTooHigh", err)
	}
	// Check the error carries the file version.
	if !strings.Contains(err.Error(), "99") {
		t.Fatalf("error should name the file version: %v", err)
	}
	after, rerr := os.ReadFile(path)
	mustNoErr(t, rerr, "read after")
	if !bytes.Equal(after, []byte(content)) {
		t.Fatalf("file was modified: %q", after)
	}
}

func TestJournalReopenThenAppend(t *testing.T) {
	path := tempJournal(t)
	buildJournal(t, path)
	clk := &testClock{t: baseTime()}
	r := newTestAt(t, path, clk)
	mustNoErr(t, r.Register("d3", "dev-d3", nil), "register d3")
	mustNoErr(t, r.Close(), "close")
	r2 := newTestAt(t, path, clk)
	defer r2.Close()
	if !stageHas(r2, "dev", "d3") {
		t.Fatal("appended record did not survive reopen")
	}
	if !stageHas(r2, "staging", "d1") || !stageHas(r2, "staging", "d2") {
		t.Fatal("prior records lost on reopen")
	}
}

// TestJournalAtomicIndexRecord verifies that a failing index promotion leaves
// no partially visible children in the log or the state.
func TestJournalAtomicIndexRecord(t *testing.T) {
	path := tempJournal(t)
	clk := &testClock{t: baseTime()}
	r := newTestAt(t, path, clk)
	mustNoErr(t, r.Register("idx", "dev-idx", []string{"c1"}), "register")
	attestBoth(t, r, "idx", baseTime())
	mustNoErr(t, r.Attest("c1", "scan", "alice", baseTime()), "c1 scan only")
	err := r.Promote("dev", "staging", "idx", "")
	if !errors.Is(err, ErrGateFailed) {
		t.Fatalf("err = %v", err)
	}
	mustNoErr(t, r.Close(), "close")
	r2 := newTestAt(t, path, clk)
	defer r2.Close()
	if stageHas(r2, "staging", "idx") || stageHas(r2, "staging", "c1") {
		t.Fatal("partial index promotion persisted in journal")
	}
}

func viewsEqual(a, b View) bool {
	if len(a.Stages) != len(b.Stages) {
		return false
	}
	for i := range a.Stages {
		x, y := a.Stages[i], b.Stages[i]
		if x.Name != y.Name || x.Immutable != y.Immutable || x.Retention != y.Retention {
			return false
		}
		if len(x.Tags) != len(y.Tags) || len(x.RetiredTags) != len(y.RetiredTags) || len(x.Digests) != len(y.Digests) {
			return false
		}
		for k, v := range x.Tags {
			if y.Tags[k] != v {
				return false
			}
		}
		for k, v := range x.RetiredTags {
			if y.RetiredTags[k] != v {
				return false
			}
		}
		for j := range x.Digests {
			d1, d2 := x.Digests[j], y.Digests[j]
			if d1.Digest != d2.Digest || d1.PromotedOut != d2.PromotedOut {
				return false
			}
			if !equalStrings(d1.Children, d2.Children) || !equalStrings(d1.Tags, d2.Tags) {
				return false
			}
			if (d1.UnreferencedSince == nil) != (d2.UnreferencedSince == nil) {
				return false
			}
			if d1.UnreferencedSince != nil && !d1.UnreferencedSince.Equal(*d2.UnreferencedSince) {
				return false
			}
			if len(d1.Attestations) != len(d2.Attestations) {
				return false
			}
			for k := range d1.Attestations {
				if d1.Attestations[k] != d2.Attestations[k] {
					return false
				}
			}
		}
	}
	return true
}

var _ = time.Second

func TestOpenEmptyJournalDoesNotRequireWrite(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "j.log")
	clk := &testClock{t: baseTime()}
	r := newTestAt(t, p, clk)
	// A brand-new journal has no file content until the first record.
	if data, err := os.ReadFile(p); err == nil && len(data) > 0 {
		// Either empty or a valid header; both are acceptable, but no record
		// bytes should exist.
		if !bytes.Equal(data, []byte(journalHeader)) {
			t.Fatalf("unexpected pre-write content: %q", data)
		}
	}
	mustNoErr(t, r.Register("d", "v", nil), "register")
	mustNoErr(t, r.Close(), "close")
	data := readFile(t, p)
	if !bytes.HasPrefix(data, []byte(journalHeader)) {
		t.Fatalf("missing header after first write: %q", data)
	}
}
