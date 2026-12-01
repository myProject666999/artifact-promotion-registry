package registry

import (
	"bytes"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"strconv"
	"strings"
)

// journal is the append-only write-ahead log.
//
// Layout:
//
//	ARTIFACT-REGISTRY 1\n
//	<json record>\t<crc32 hex>\n        (one line per record)
//
// The CRC covers the JSON bytes, not the tab or newline. A reader stops at the
// first line whose CRC does not match, whose JSON does not parse, or that is
// not newline-terminated; everything before it stands. That makes a log
// truncated at any byte position replay to exactly the state produced by the
// complete records it still contains.
type journal struct {
	path     string
	f        *os.File
	writeOff int64
	// needsHeader is set when the file is empty or its header was truncated:
	// the header is written together with the first record instead of on open,
	// so opening a log never modifies it.
	needsHeader bool
}

const (
	journalMagic   = "ARTIFACT-REGISTRY"
	journalVersion = 1
)

// journalHeader is the first line of every journal, derived from the version
// constant so the two can never drift apart.
var journalHeader = journalMagic + " " + strconv.Itoa(journalVersion) + "\n"

// openJournal opens or creates the journal at path. An empty path yields an
// in-memory journal that behaves identically but persists nothing.
func openJournal(path string) (*journal, []journalRecord, error) {
	if path == "" {
		return &journal{}, nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, nil, err
	}
	// A log truncated inside its header contains no complete records at all.
	// Treat it as an empty log rather than an error, so truncation at every
	// byte position replays to the state of the complete records only (here,
	// none). The partial header bytes are replaced below.
	if len(data) < len(journalHeader) && strings.HasPrefix(journalHeader, string(data)) {
		data = nil
	}
	recs, headerLen, err := decodeJournal(data)
	if err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, nil, err
	}
	j := &journal{path: path, f: f}
	if len(data) == 0 {
		j.needsHeader = true
		return j, nil, nil
	}
	// Opening a log never rewrites it. The write cursor is placed just past
	// the last intact record; a trailing partial or damaged line stays on disk
	// untouched until the next append, which truncates it away first. This
	// keeps a corrupt tail available for inspection.
	if int64(headerLen) < int64(len(data)) {
		j.writeOff = lastGoodOffset(data, headerLen)
	} else {
		j.writeOff = int64(len(data))
	}
	return j, recs, nil
}

// decodeJournal parses the header and every intact record. It returns the
// header length and any header-level error. A bad header is ErrCorruptLog; a
// too-new version is ErrVersionTooHigh and the caller must not touch the file.
func decodeJournal(data []byte) (recs []journalRecord, headerLen int, err error) {
	if len(data) == 0 {
		return nil, 0, nil
	}
	nl := bytes.IndexByte(data, '\n')
	if nl < 0 {
		// Even the header is incomplete. Treat as empty; the caller will keep
		// the existing bytes? No: an incomplete header means no record can be
		// recovered, and we refuse to guess. Report corrupt.
		if bytes.HasPrefix(data, []byte(journalMagic)) {
			return nil, 0, fmt.Errorf("%w: header is not newline terminated", ErrCorruptLog)
		}
		return nil, 0, ErrCorruptLog
	}
	header := string(data[:nl])
	fields := bytes.Fields([]byte(header))
	if len(fields) != 2 || string(fields[0]) != journalMagic {
		return nil, 0, fmt.Errorf("%w: unexpected header %q", ErrCorruptLog, header)
	}
	ver, perr := strconv.Atoi(string(fields[1]))
	if perr != nil {
		return nil, 0, fmt.Errorf("%w: unparseable version in header %q", ErrCorruptLog, header)
	}
	if ver > journalVersion {
		return nil, 0, fmt.Errorf("%w: file version %d, supported %d", ErrVersionTooHigh, ver, journalVersion)
	}
	if ver != journalVersion {
		return nil, 0, fmt.Errorf("%w: unsupported file version %d", ErrCorruptLog, ver)
	}
	headerLen = nl + 1
	off := headerLen
	for off < len(data) {
		nl := bytes.IndexByte(data[off:], '\n')
		if nl < 0 {
			break // unterminated final line: stop, keep what came before
		}
		line := data[off : off+nl]
		rec, ok := decodeRecord(line)
		if !ok {
			break
		}
		recs = append(recs, rec)
		off += nl + 1
	}
	return recs, headerLen, nil
}

// lastGoodOffset returns the byte offset just past the last intact record.
func lastGoodOffset(data []byte, headerLen int) int64 {
	off := headerLen
	for off < len(data) {
		nl := bytes.IndexByte(data[off:], '\n')
		if nl < 0 {
			break
		}
		if _, ok := decodeRecord(data[off : off+nl]); !ok {
			break
		}
		off += nl + 1
	}
	return int64(off)
}

func decodeRecord(line []byte) (journalRecord, bool) {
	tab := bytes.LastIndexByte(line, '\t')
	if tab < 0 {
		return journalRecord{}, false
	}
	payload, crcHex := line[:tab], line[tab+1:]
	want, err := strconv.ParseUint(string(crcHex), 16, 32)
	if err != nil || uint32(want) != crc32.ChecksumIEEE(payload) {
		return journalRecord{}, false
	}
	var rec journalRecord
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return journalRecord{}, false
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return journalRecord{}, false
	}
	return rec, true
}

// encodeRecord renders one record as a newline-terminated line.
func encodeRecord(rec journalRecord) ([]byte, error) {
	payload, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.Write(payload)
	buf.WriteByte('\t')
	buf.WriteString(fmt.Sprintf("%08x", crc32.ChecksumIEEE(payload)))
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

// append writes one record durably and returns the offset it started at so a
// caller can roll back a rejected record.
func (j *journal) append(rec journalRecord) (int64, error) {
	if j.f == nil {
		return 0, nil
	}
	line, err := encodeRecord(rec)
	if err != nil {
		return 0, err
	}
	off := j.writeOff
	// Discard any partial or damaged tail left over from an interrupted
	// write so the new record begins at a clean boundary.
	if err := j.f.Truncate(off); err != nil {
		return off, err
	}
	if j.needsHeader {
		if _, err := j.f.WriteAt([]byte(journalHeader), off); err != nil {
			return off, err
		}
		off += int64(len(journalHeader))
		j.needsHeader = false
	}
	if _, err := j.f.WriteAt(line, off); err != nil {
		// Best effort: remove a partial write so the next append starts clean.
		_ = j.f.Truncate(off)
		return off, err
	}
	if err := j.f.Sync(); err != nil {
		_ = j.f.Truncate(off)
		return off, err
	}
	j.writeOff = off + int64(len(line))
	return off, nil
}

// truncate rolls the journal back to off, used when a record was written but
// its in-memory application failed.
func (j *journal) truncate(off int64) {
	if j.f == nil {
		return
	}
	if err := j.f.Truncate(off); err == nil {
		j.writeOff = off
	}
}

func (j *journal) close() error {
	if j.f == nil {
		return nil
	}
	return j.f.Close()
}
