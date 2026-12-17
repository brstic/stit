package schema

import (
	"testing"

	"github.com/brstic/stit/internal/strictjson"
)

func ip(n int) *int      { return &n }
func i64(n int64) *int64 { return &n }

func orderSchema() *Schema {
	return &Schema{Type: "object", Required: []string{"sku", "qty"}, Properties: map[string]*Schema{
		"sku":  {Type: "string", MaxLength: ip(32), Pattern: `^[A-Z0-9-]+$`},
		"qty":  {Type: "integer", Minimum: i64(1), Maximum: i64(10)},
		"gift": {Type: "boolean"},
		"note": {Type: "string", MaxLength: ip(10), Nullable: true},
		"tags": {Type: "array", MaxItems: ip(2), Items: &Schema{Type: "string", Enum: []string{"a", "b"}}},
	}}
}

func TestValidate(t *testing.T) {
	s := orderSchema()
	if err := s.Compile(); err != nil {
		t.Fatal(err)
	}
	ok := []string{
		`{"sku":"MF-PRO","qty":1}`,
		`{"sku":"MF-PRO","qty":10,"gift":true,"note":null,"tags":["a","b"]}`,
	}
	bad := []string{
		`{"sku":"MF-PRO"}`,
		`{"sku":"MF-PRO","qty":0}`,
		`{"sku":"MF-PRO","qty":11}`,
		`{"sku":"MF-PRO","qty":1.5}`,
		`{"sku":"MF-PRO","qty":"1"}`,
		`{"sku":"mf pro","qty":1}`,
		`{"sku":"MF-PRO","qty":1,"admin":true}`,
		`{"sku":"MF-PRO","qty":1,"note":"much too long"}`,
		`{"sku":"MF-PRO","qty":1,"tags":["a","b","a"]}`,
		`{"sku":"MF-PRO","qty":1,"tags":["z"]}`,
		`{"sku":null,"qty":1}`,
		`[]`,
	}
	for _, doc := range ok {
		v, _ := strictjson.Generic([]byte(doc))
		if err := s.Validate(v); err != nil {
			t.Errorf("%s: %v", doc, err)
		}
	}
	for _, doc := range bad {
		v, _ := strictjson.Generic([]byte(doc))
		if err := s.Validate(v); err == nil {
			t.Errorf("%s: accepted", doc)
		}
	}
}

func TestCompileRejectsUnbounded(t *testing.T) {
	for name, s := range map[string]*Schema{
		"string without bound": {Type: "string"},
		"array without bound":  {Type: "array", Items: &Schema{Type: "boolean"}},
		"unknown type":         {Type: "number"},
		"undeclared required":  {Type: "object", Required: []string{"x"}},
		"bad pattern":          {Type: "string", MaxLength: ip(1), Pattern: "("},
	} {
		if err := s.Compile(); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
}
