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
