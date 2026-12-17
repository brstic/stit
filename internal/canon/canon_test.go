package canon

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCanonicalize(t *testing.T) {
	cases := []struct{ in, want string }{
		{`{"b":1,"a":2}`, `{"a":2,"b":1}`},
		{` { "z" : [ 3 , 2 , 1 ] , "a" : { "y" : null , "x" : true } } `, `{"a":{"x":true,"y":null},"z":[3,2,1]}`},
		{`{"s":"line\nbreak \"q\" \\ \u0001 \u00e9 \ud83d\ude00"}`, "{\"s\":\"line\\nbreak \\\"q\\\" \\\\ \\u0001 é 😀\"}"},
		{`{"\u20ac":1,"\r":2,"\ufb33":3,"1":4,"\ud83d\ude00":5,"\u0080":6,"\u00f6":7}`, "{\"\\r\":2,\"1\":4,\"\u0080\":6,\"\u00f6\":7,\"\u20ac\":1,\"\U0001f600\":5,\"\ufb33\":3}"},
		{`{"n":-0,"m":9007199254740991}`, `{"m":9007199254740991,"n":0}`},
		{`[]`, `[]`},
		{`{}`, `{}`},
	}
	for _, c := range cases {
		got, err := Canonicalize([]byte(c.in))
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if string(got) != c.want {
			t.Errorf("in  %s\ngot  %s\nwant %s", c.in, got, c.want)
		}
	}
}

func TestRejects(t *testing.T) {
	for in, want := range map[string]error{
		`{"a":1.5}`:              ErrFloat,
		`{"a":1e3}`:              ErrFloat,
		`{"a":9007199254740992}`: ErrRange,
	} {
		if _, err := Canonicalize([]byte(in)); !errors.Is(err, want) {
			t.Errorf("%s: got %v want %v", in, err, want)
		}
	}
	if _, err := Canonicalize([]byte(`{"a":1,"a":1}`)); err == nil {
		t.Error("duplicate key accepted")
	}
	if _, err := Marshal(map[string]any{"a": "\xff"}); !errors.Is(err, ErrInvalidUTF8) {
		t.Errorf("invalid utf8: %v", err)
	}
}

func TestStableAcrossInsertionOrder(t *testing.T) {
	a, _ := Hash(map[string]any{"order_id": "o-1", "tenant": "workshop", "n": 3})
	b, _ := Hash(map[string]any{"n": 3, "tenant": "workshop", "order_id": "o-1"})
	if a != b {
		t.Fatal("hash depends on insertion order")
	}
}

// TestVectors writes and checks the shared vectors consumed by the Rust
// agent and the SDKs, so every implementation agrees byte for byte.
func TestVectors(t *testing.T) {
	type vec struct {
		Input     json.RawMessage `json:"input"`
		Canonical string          `json:"canonical"`
		SHA256    string          `json:"sha256"`
	}
	inputs := []string{
		`{"order_id":"o-1001","tenant":"workshop"}`,
		`{"b":[1,2,{"d":null,"c":true}],"a":"é\n\"x\""}`,
		`{"amount":129900,"currency":"RSD","customer":"c-77","items":[{"sku":"MF-PRO","qty":1}]}`,
		`{"\u20ac":1,"\r":2,"1":4,"\ud83d\ude00":5,"\u00f6":7}`,
		`{}`,
	}
	var out []vec
	for _, in := range inputs {
		c, err := Canonicalize([]byte(in))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, vec{Input: json.RawMessage(in), Canonical: string(c), SHA256: HashBytes(c)})
	}
	path := filepath.Join("..", "..", "testdata", "vectors", "canon.json")
	want, _ := json.MarshalIndent(out, "", "  ")
	want = append(want, '\n')
	if os.Getenv("STIT_UPDATE_VECTORS") == "1" {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("vectors missing (run with STIT_UPDATE_VECTORS=1): %v", err)
	}
	if string(got) != string(want) {
		t.Fatal("testdata/vectors/canon.json is stale; run with STIT_UPDATE_VECTORS=1")
	}
}
