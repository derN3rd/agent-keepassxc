// Package redact removes secret values, and the encodings tools print by
// accident, from a byte stream (docs/design.md §6.6).
package redact

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"slices"
)

// Secret is a named secret value. Name appears in markers; Value never does.
type Secret struct {
	Name  string
	Value []byte
}

// Pattern is one byte sequence to redact and the name its marker shows.
type Pattern struct {
	Name  string
	Bytes []byte
}

var base64Encodings = []*base64.Encoding{
	base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
}

// Patterns returns every byte sequence to redact for secrets: each value raw,
// base64 (4 alphabets), percent-encoded, JSON-escaped and hex, plus base64 of
// "a:b" for every ordered pair of secrets (HTTP Basic auth, named "A+B").
// Empty values are skipped and duplicates removed (the first name wins).
func Patterns(secrets []Secret) []Pattern {
	var out []Pattern
	add := func(name string, b []byte) {
		for _, p := range out {
			if bytes.Equal(p.Bytes, b) {
				clear(b)
				return
			}
		}
		if len(b) > 0 {
			out = append(out, Pattern{name, b})
		}
	}
	var active []Secret
	for _, s := range secrets {
		if len(s.Value) > 0 {
			active = append(active, s)
		}
	}
	for _, s := range active {
		v := s.Value
		add(s.Name, bytes.Clone(v))
		for _, enc := range base64Encodings {
			add(s.Name, enc.AppendEncode(nil, v))
		}
		// ponytail: the url and json escapers only take strings, so these
		// copies are left to the GC instead of being zeroed.
		str := string(v)
		add(s.Name, []byte(url.QueryEscape(str)))
		add(s.Name, []byte(url.PathEscape(str)))
		j, _ := json.Marshal(str) // marshalling a string cannot fail
		add(s.Name, j[1:len(j)-1])
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false) // most non-Go encoders leave <>& alone
		_ = enc.Encode(str)
		add(s.Name, b.Bytes()[1:b.Len()-2]) // strip the quotes and newline
		h := hex.AppendEncode(nil, v)
		upper := bytes.ToUpper(h) // before add, which zeroes h if it is a duplicate
		add(s.Name, h)
		add(s.Name, upper)
	}
	for i, a := range active {
		for j, b := range active {
			if i == j {
				continue
			}
			pair := append(append(append([]byte{}, a.Value...), ':'), b.Value...)
			for _, enc := range base64Encodings {
				add(a.Name+"+"+b.Name, enc.AppendEncode(nil, pair))
			}
			clear(pair)
		}
	}
	return out
}

// longRegion is how long a run of overlapping matches may grow before its
// marker is written early, so a stream like "aaaa…" with a secret "aa"
// cannot make the writer buffer without bound. A var so tests can shrink it.
var longRegion = 4096

var errClosed = errors.New("redact: write after Close")

// Writer redacts everything written to it before passing it to dst. It holds
// back the bytes a later write could still turn into a match; Close flushes
// them. A Writer is safe for one goroutine only.
type Writer struct {
	dst    io.Writer
	pats   []Pattern
	maxLen int
	buf    []byte // received, not yet written to dst
	skip   int    // buf[:skip] belongs to a region whose marker is already written
	closed bool
}

// NewWriter returns a Writer that redacts secrets on their way to dst.
func NewWriter(dst io.Writer, secrets []Secret) *Writer {
	w := &Writer{dst: dst, pats: Patterns(secrets)}
	for _, p := range w.pats {
		w.maxLen = max(w.maxLen, len(p.Bytes))
	}
	return w
}

// Write redacts p into dst. It returns len(p) on success even when some
// bytes are still held back.
func (w *Writer) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errClosed
	}
	if len(w.pats) == 0 {
		return w.dst.Write(p)
	}
	if len(w.buf)+len(p) > cap(w.buf) {
		// Grow by hand so the old array is zeroed rather than left to the GC.
		nb := make([]byte, len(w.buf), 2*(len(w.buf)+len(p)))
		copy(nb, w.buf)
		clear(w.buf)
		w.buf = nb
	}
	w.buf = append(w.buf, p...)
	if err := w.flush(false); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close writes the held-back bytes, redacted, and wipes the writer's
// buffer and patterns. It does not close dst.
func (w *Writer) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	err := w.flush(true)
	clear(w.buf)
	w.buf = nil
	for _, p := range w.pats {
		clear(p.Bytes)
	}
	w.pats = nil
	return err
}

// region is a run of overlapping matches; best is its longest single match.
type region struct {
	start, end, best int
	name             string
	written          bool // marker already written (see skip)
}

// regions returns the union of all matches in buf, merged where they overlap.
// Adjacent matches stay separate regions.
func (w *Writer) regions() []region {
	var ms []region
	if w.skip > 0 {
		ms = append(ms, region{end: w.skip, written: true})
	}
	// ponytail: one bytes.Index pass per pattern; Aho-Corasick if many secrets make this slow.
	for _, p := range w.pats {
		for i := 0; ; {
			j := bytes.Index(w.buf[i:], p.Bytes)
			if j < 0 {
				break
			}
			ms = append(ms, region{i + j, i + j + len(p.Bytes), len(p.Bytes), p.Name, false})
			i += j + 1
		}
	}
	slices.SortStableFunc(ms, func(a, b region) int { return cmp.Compare(a.start, b.start) })
	var rs []region
	for _, m := range ms {
		if n := len(rs); n > 0 && m.start < rs[n-1].end {
			r := &rs[n-1]
			r.end = max(r.end, m.end)
			r.written = r.written || m.written
			if m.best > r.best { // strictly longer: ties keep the leftmost
				r.best, r.name = m.best, m.name
			}
			continue
		}
		rs = append(rs, m)
	}
	return rs
}

// flush writes every byte of buf that no later write can change. Unless
// final, a match could still start in the last maxLen-1 bytes, so those stay,
// and so does a region reaching into them, since a later match could overlap
// and extend it.
func (w *Writer) flush(final bool) error {
	cut := len(w.buf)
	if !final {
		cut = max(0, cut-(w.maxLen-1))
	}
	var out []byte
	pos, keep, skip := 0, cut, -1
	for _, r := range w.regions() {
		if r.end > cut && r.end-r.start <= w.maxLen+longRegion {
			keep = min(r.start, cut) // may still grow: hold it back whole
			break
		}
		out = append(out, w.buf[pos:r.start]...)
		if !r.written {
			out = append(out, "[REDACTED:"+r.name+"]"...)
		}
		pos = r.end
		if r.end > cut {
			// Too long to hold: the marker is out, keep only the tail a later
			// match could still overlap, remembered as covered.
			keep, skip = cut, r.end-cut
			break
		}
	}
	if pos < keep {
		out = append(out, w.buf[pos:keep]...)
	}
	if skip < 0 {
		skip = max(0, w.skip-keep) // the covered prefix shifts with the buffer
	}
	n := copy(w.buf, w.buf[keep:])
	clear(w.buf[n:])
	w.buf, w.skip = w.buf[:n], skip
	if len(out) == 0 {
		return nil
	}
	_, err := w.dst.Write(out)
	return err
}
