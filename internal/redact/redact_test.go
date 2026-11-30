package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func sec(name, value string) Secret { return Secret{Name: name, Value: []byte(value)} }

// redactChunks writes each chunk separately, closes, and returns what reached dst.
func redactChunks(t testing.TB, secrets []Secret, chunks ...[]byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := NewWriter(&out, secrets)
	for _, c := range chunks {
		if n, err := w.Write(c); n != len(c) || err != nil {
			t.Fatalf("Write returned (%d, %v), want (%d, nil)", n, err, len(c))
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return out.Bytes()
}

// checkEverySplit redacts in as one write and as two writes split at every index;
// every result must equal want.
func checkEverySplit(t *testing.T, secrets []Secret, in, want string) {
	t.Helper()
	for i := 0; i <= len(in); i++ {
		got := redactChunks(t, secrets, []byte(in[:i]), []byte(in[i:]))
		if string(got) != want {
			t.Fatalf("split at %d: got %q, want %q", i, got, want)
		}
	}
}

func TestPatterns(t *testing.T) {
	v := "s3cr:t/x"
	jsonV, _ := json.Marshal(v)
	want := []string{
		v,
		base64.StdEncoding.EncodeToString([]byte(v)),
		base64.RawStdEncoding.EncodeToString([]byte(v)),
		base64.URLEncoding.EncodeToString([]byte(v)),
		base64.RawURLEncoding.EncodeToString([]byte(v)),
		url.QueryEscape(v),
		url.PathEscape(v),
		string(jsonV[1 : len(jsonV)-1]),
		hex.EncodeToString([]byte(v)),
		strings.ToUpper(hex.EncodeToString([]byte(v))),
	}
	got := Patterns([]Secret{sec("P", v), {Name: "E"}})
	for i, w := range want {
		found := false
		for _, p := range got {
			found = found || (p.Name == "P" && string(p.Bytes) == w)
		}
		if !found {
			t.Errorf("variant %d missing", i)
		}
	}
	for i, p := range got {
		if p.Name != "P" || len(p.Bytes) == 0 {
			t.Errorf("pattern %d: name %q, length %d; want name P and non-empty", i, p.Name, len(p.Bytes))
		}
		for j := range i {
			if bytes.Equal(got[j].Bytes, p.Bytes) {
				t.Errorf("patterns %d and %d are duplicates", j, i)
			}
		}
	}
}

func TestPatternsJSONWithoutHTMLEscaping(t *testing.T) {
	// Go escapes <>& by default; most other JSON encoders do not.
	got := Patterns([]Secret{sec("P", `a&b<c>"d`)})
	bs := "\\" // written this way so no tool rewrites the escapes
	goEscaped := "a" + bs + "u0026b" + bs + "u003cc" + bs + "u003e" + bs + `"d`
	for _, w := range []string{goEscaped, "a&b<c>" + bs + `"d`} {
		found := false
		for _, p := range got {
			found = found || string(p.Bytes) == w
		}
		if !found {
			t.Errorf("JSON variant %q missing", w)
		}
	}
}

func TestPatternsUpperHexOfDuplicate(t *testing.T) {
	// B's lower hex "6a6b" duplicates A's raw value; its upper hex must survive.
	got := Patterns([]Secret{sec("A", "6a6b"), sec("B", "jk")})
	found := false
	for _, p := range got {
		found = found || (p.Name == "B" && string(p.Bytes) == "6A6B")
	}
	if !found {
		t.Error("upper hex of B missing")
	}
}

func TestPatternsIdenticalSecretsHaveNoZeroPattern(t *testing.T) {
	for i, p := range Patterns([]Secret{sec("A", "same"), sec("B", "same")}) {
		if len(bytes.Trim(p.Bytes, "\x00")) == 0 {
			t.Errorf("pattern %d (%s) is all zero bytes", i, p.Name)
		}
	}
}

func TestBasicAuthPair(t *testing.T) {
	secrets := []Secret{sec("U", "alice"), sec("P", "pw")}
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	in := "Authorization: Basic " + b64("alice:pw") + "\nAuthorization: Basic " + b64("pw:alice") + "\n"
	want := "Authorization: Basic [REDACTED:U+P]\nAuthorization: Basic [REDACTED:P+U]\n"
	checkEverySplit(t, secrets, in, want)
}

func TestSplitAcrossWrites(t *testing.T) {
	got := redactChunks(t, []Secret{sec("P", "hunter22")}, []byte("xx hun"), []byte("ter22 yy"))
	if string(got) != "xx [REDACTED:P] yy" {
		t.Fatalf("got %q", got)
	}
}

func TestOverlappingSecrets(t *testing.T) {
	checkEverySplit(t, []Secret{sec("U", "bob"), sec("P", "bobsecret")}, "bobsecret bob", "[REDACTED:P] [REDACTED:U]")
}

func TestChainedOverlap(t *testing.T) {
	// A greedy left-to-right scan would emit [REDACTED:U]cdef and leak the tail of P.
	secrets := []Secret{sec("U", "ab"), sec("P", "bcdef")}
	checkEverySplit(t, secrets, "abcdef", "[REDACTED:P]")
	for i := 0; i <= 6; i++ {
		if got := redactChunks(t, secrets, []byte("abcdef"[:i]), []byte("abcdef"[i:])); bytes.Contains(got, []byte("cdef")) {
			t.Fatalf("split at %d: tail of P leaked", i)
		}
	}
}

func TestAdjacentMatchesStaySeparate(t *testing.T) {
	checkEverySplit(t, []Secret{sec("U", "ab"), sec("P", "cd")}, "abcd", "[REDACTED:U][REDACTED:P]")
}

func TestNoSecretsPassthrough(t *testing.T) {
	for _, secrets := range [][]Secret{nil, {{Name: "E"}}} {
		var out bytes.Buffer
		w := NewWriter(&out, secrets)
		if n, err := w.Write([]byte("hello")); n != 5 || err != nil {
			t.Fatalf("Write returned (%d, %v)", n, err)
		}
		if out.String() != "hello" {
			t.Fatalf("before Close: got %q, want no holdback", out.String())
		}
		if err := w.Close(); err != nil || out.String() != "hello" {
			t.Fatalf("after Close: got %q, %v", out.String(), err)
		}
	}
}

func TestLongOverlapChainIsBounded(t *testing.T) {
	// Every pair of "a"s matches, so the whole run is one region that never ends.
	var out bytes.Buffer
	w := NewWriter(&out, []Secret{sec("P", "aa")})
	chunk := bytes.Repeat([]byte("a"), 1000)
	for range 200 {
		if _, err := w.Write(chunk); err != nil {
			t.Fatal(err)
		}
		if limit := 2*w.maxLen + longRegion; len(w.buf) > limit {
			t.Fatalf("holding %d bytes, limit %d", len(w.buf), limit)
		}
	}
	if _, err := w.Write([]byte("xyz")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if out.String() != "[REDACTED:P]xyz" {
		t.Fatalf("got %d bytes, want one marker and xyz", out.Len())
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("boom") }

func TestDstErrorIsReturned(t *testing.T) {
	w := NewWriter(failWriter{}, []Secret{sec("P", "x")})
	_, err := w.Write([]byte("hello"))
	if err == nil {
		err = w.Close()
	}
	if err == nil {
		t.Fatal("dst error was swallowed")
	}
}

// region is a run of overlapping matches in the oracle.
type span struct {
	start, end, best int
	name             string
}

// oracle computes what Writer must produce, without Writer's code: every
// occurrence of every pattern in the whole input, found byte by byte,
// overlapping ones merged into one region named after its longest match
// (leftmost on ties). Adjacent occurrences stay separate regions.
func oracle(in []byte, pats []Pattern) []span {
	var ms []span
	for _, p := range pats {
		for i := 0; i+len(p.Bytes) <= len(in); i++ {
			if bytes.Equal(in[i:i+len(p.Bytes)], p.Bytes) {
				ms = append(ms, span{i, i + len(p.Bytes), len(p.Bytes), p.Name})
			}
		}
	}
	slices.SortFunc(ms, func(a, b span) int { return a.start - b.start })
	var rs []span
	for _, m := range ms {
		if n := len(rs); n > 0 && m.start < rs[n-1].end {
			if m.best > rs[n-1].best {
				rs[n-1].best, rs[n-1].name = m.best, m.name
			}
			rs[n-1].end = max(rs[n-1].end, m.end)
			continue
		}
		rs = append(rs, m)
	}
	return rs
}

// mismatch checks out against the oracle's regions: every byte outside a
// region appears verbatim, in order, and each region is exactly one marker in
// its place. So no covered byte can reach out in plain text, not even one.
// With names false any marker name is accepted (early markers for long chains
// carry the name known at that time). It returns "" or a description that
// holds only positions, never secret bytes.
func mismatch(in, out []byte, regions []span, pats []Pattern, names bool) string {
	o, pos := 0, 0
	take := func(b []byte) bool {
		if !bytes.HasPrefix(out[o:], b) {
			return false
		}
		o += len(b)
		return true
	}
	for i, r := range regions {
		if !take(in[pos:r.start]) {
			return fmt.Sprintf("plain bytes [%d,%d) before region %d differ", pos, r.start, i)
		}
		marked := false
		for _, p := range pats {
			if (!names || p.Name == r.name) && take([]byte("[REDACTED:"+p.Name+"]")) {
				marked = true
				break
			}
		}
		if !marked {
			return fmt.Sprintf("region %d [%d,%d) is not exactly one marker", i, r.start, r.end)
		}
		pos = r.end
	}
	if !take(in[pos:]) || o != len(out) {
		return fmt.Sprintf("plain bytes [%d,%d) after the last region differ", pos, len(in))
	}
	return ""
}

func FuzzEveryByteBoundary(f *testing.F) {
	f.Add([]byte("alice"), []byte("hunter22"), []byte("user=alice pass=hunter22 done"), uint8(0), uint16(5), uint8(0))
	f.Add([]byte("ab"), []byte("bcdef"), []byte("xxabcdefyy"), uint8(3), uint16(0), uint8(0))
	f.Add([]byte("bob"), []byte("bobsecret"), []byte("bobsecret bob"), uint8(7), uint16(13), uint8(0))
	f.Add([]byte("aa"), []byte("a:"), []byte("aaaa:aaa"), uint8(1), uint16(2), uint8(3))
	f.Add([]byte("alice"), []byte("pw"), []byte("Authorization: Basic \n"), uint8(25), uint16(21), uint8(0))
	f.Add([]byte("x"), []byte("s3cr:t/x"), []byte("{\"k\":\"\"}"), uint8(9), uint16(6), uint8(0))
	f.Add([]byte("aa"), []byte("a"), bytes.Repeat([]byte("a"), 200), uint8(0), uint16(50), uint8(1))
	f.Add([]byte("abab"), []byte("bab"), []byte("x"+strings.Repeat("ab", 60)+"y"), uint8(0), uint16(1), uint8(5))
	f.Fuzz(func(t *testing.T, user, pass, data []byte, pick uint8, at uint16, small uint8) {
		if len(user) > 32 || len(pass) > 32 || len(data) > 256 {
			t.Skip()
		}
		names := true
		if small%2 == 1 {
			// Shrink longRegion so overlap chains take the early-marker path.
			defer func(old int) { longRegion = old }(longRegion)
			longRegion = int(small/2) % 16
			names = false
		}
		secrets := []Secret{{Name: "U", Value: user}, {Name: "P", Value: pass}}
		pats := Patterns(secrets)
		if len(pats) == 0 {
			return
		}
		// Embed one variant so every input contains something to redact.
		k := int(at) % (len(data) + 1)
		in := append(append(append([]byte{}, data[:k]...), pats[int(pick)%len(pats)].Bytes...), data[k:]...)
		regions := oracle(in, pats)

		if m := mismatch(in, redactChunks(t, secrets, in), regions, pats, names); m != "" {
			t.Fatalf("single write: %s", m)
		}
		for i := 0; i <= len(in); i++ {
			if m := mismatch(in, redactChunks(t, secrets, in[:i], in[i:]), regions, pats, names); m != "" {
				t.Fatalf("split at %d: %s", i, m)
			}
		}
		var bytewise [][]byte
		for i := range in {
			bytewise = append(bytewise, in[i:i+1])
		}
		if m := mismatch(in, redactChunks(t, secrets, bytewise...), regions, pats, names); m != "" {
			t.Fatalf("byte-by-byte writes: %s", m)
		}
	})
}
