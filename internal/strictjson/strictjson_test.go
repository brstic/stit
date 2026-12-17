package strictjson

import (
	"errors"
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want error
	}{
		{"ok", `{"a":1,"b":[{"c":2},{"c":3}]}`, nil},
		{"dup top", `{"a":1,"a":2}`, ErrDuplicateKey},
		{"dup nested", `{"a":{"x":1,"x":1}}`, ErrDuplicateKey},
		{"dup in array", `[{"x":1},{"y":1,"y":2}]`, ErrDuplicateKey},
		{"trailing", `{"a":1} {"b":2}`, ErrTrailingData},
		{"trailing garbage", `{"a":1}x`, ErrTrailingData},
		{"deep", strings.Repeat("[", MaxDepth+2) + strings.Repeat("]", MaxDepth+2), ErrTooDeep},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := Validate([]byte(c.in))
			if c.want == nil && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	if err := Validate([]byte(`{"a":`)); err == nil {
		t.Fatal("truncated document accepted")
	}
}

func TestUnmarshalUnknownField(t *testing.T) {
	var v struct {
		A int `json:"a"`
	}
	if err := Unmarshal([]byte(`{"a":1,"b":2}`), &v); err == nil {
		t.Fatal("unknown field accepted")
	}
	if err := UnmarshalLoose([]byte(`{"a":1,"b":2}`), &v); err != nil || v.A != 1 {
		t.Fatalf("loose decode failed: %v", err)
	}
}

func TestCaseVariantsAndEncoding(t *testing.T) {
	type doc struct {
		Kid  string   `json:"kid"`
		N    int      `json:"n,omitempty"`
		Tags []string `json:"tags,omitempty"`
		Sub  *struct {
			A string `json:"a"`
		} `json:"sub,omitempty"`
	}
	bad := map[string]string{
		"case duplicate":     `{"kid":"a","KID":"b"}`,
		"case variant alone": `{"Kid":"a"}`,
		"nested case":        `{"kid":"a","sub":{"A":"x"}}`,
		"null scalar":        `{"kid":null}`,
		"null number":        `{"kid":"a","n":null}`,
		"null in list":       `{"kid":"a","tags":[null]}`,
		"lone high":          `{"kid":"\ud800"}`,
		"lone low":           `{"kid":"\udc00"}`,
		"high then text":     `{"kid":"\ud800x"}`,
		"invalid utf8":       "{\"kid\":\"\xff\"}",
		"array for object":   `["kid"]`,
	}
	for name, in := range bad {
		var d doc
		if err := Unmarshal([]byte(in), &d); err == nil {
			t.Errorf("%s: accepted %q as %+v", name, in, d)
		}
		if name == "case variant alone" || name == "nested case" || name == "array for object" {
			continue
		}
		var l doc
		if err := UnmarshalLoose([]byte(in), &l); err == nil {
			t.Errorf("%s (loose): accepted %q", name, in)
		}
	}
	good := []string{`{"kid":"a"}`, `{"kid":"\ud83d\ude00","sub":null,"tags":null}`, `{"kid":"a\\u0041"}`, `{"kid":"š"}`}
	for _, in := range good {
		var d doc
		if err := Unmarshal([]byte(in), &d); err != nil {
			t.Errorf("rejected %q: %v", in, err)
		}
	}
	// A loose reader ignores unknown members but still refuses one that
	// shadows a known field.
	var l doc
	if err := UnmarshalLoose([]byte(`{"kid":"a","future":1}`), &l); err != nil {
		t.Errorf("loose rejected an unknown member: %v", err)
	}
	if err := UnmarshalLoose([]byte(`{"kid":"a","Sub":{"a":"x"}}`), &l); err == nil {
		t.Error("loose accepted a case variant of a known member")
	}
}
