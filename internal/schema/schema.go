// Package schema is a deliberately small, positive JSON schema used for
// request and response bodies on public routes. "Positive" means the default
// is rejection: an object may only contain the listed properties unless it
// explicitly opts out, and every value must have a declared type.
package schema

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Schema describes one JSON value.
type Schema struct {
	Type       string             `json:"type" yaml:"type"`
	Properties map[string]*Schema `json:"properties,omitempty" yaml:"properties,omitempty"`
	Required   []string           `json:"required,omitempty" yaml:"required,omitempty"`
	// AdditionalProperties defaults to false.
	AdditionalProperties bool     `json:"additionalProperties,omitempty" yaml:"additionalProperties,omitempty"`
	Items                *Schema  `json:"items,omitempty" yaml:"items,omitempty"`
	MaxItems             *int     `json:"maxItems,omitempty" yaml:"maxItems,omitempty"`
	MinLength            *int     `json:"minLength,omitempty" yaml:"minLength,omitempty"`
	MaxLength            *int     `json:"maxLength,omitempty" yaml:"maxLength,omitempty"`
	Pattern              string   `json:"pattern,omitempty" yaml:"pattern,omitempty"`
	Enum                 []string `json:"enum,omitempty" yaml:"enum,omitempty"`
	Minimum              *int64   `json:"minimum,omitempty" yaml:"minimum,omitempty"`
	Maximum              *int64   `json:"maximum,omitempty" yaml:"maximum,omitempty"`
	Nullable             bool     `json:"nullable,omitempty" yaml:"nullable,omitempty"`

	re *regexp.Regexp
}

// Compile checks the schema itself and prepares patterns. It must be called
// once before Validate.
func (s *Schema) Compile() error { return s.compile("$", 0) }

func (s *Schema) compile(path string, depth int) error {
	if depth > 32 {
		return fmt.Errorf("%s: schema nested too deeply", path)
	}
	switch s.Type {
	case "object":
		for _, r := range s.Required {
			if _, ok := s.Properties[r]; !ok {
				return fmt.Errorf("%s: required property %q is not declared", path, r)
			}
		}
		for name, p := range s.Properties {
			if p == nil {
				return fmt.Errorf("%s.%s: empty schema", path, name)
			}
			if err := p.compile(path+"."+name, depth+1); err != nil {
				return err
			}
		}
	case "array":
		if s.Items == nil {
			return fmt.Errorf("%s: array needs items", path)
		}
		if s.MaxItems == nil {
			return fmt.Errorf("%s: array needs maxItems (unbounded arrays are not allowed)", path)
		}
		return s.Items.compile(path+"[]", depth+1)
	case "string":
		if s.MaxLength == nil && len(s.Enum) == 0 {
			return fmt.Errorf("%s: string needs maxLength or enum", path)
		}
		if s.Pattern != "" {
			re, err := regexp.Compile(s.Pattern)
			if err != nil {
				return fmt.Errorf("%s: pattern: %v", path, err)
			}
			s.re = re
		}
	case "integer", "boolean":
	default:
		return fmt.Errorf("%s: unsupported type %q", path, s.Type)
	}
	return nil
}

// Validate checks a decoded JSON value (as produced with json.Number).
func (s *Schema) Validate(v any) error { return s.validate("$", v) }

func (s *Schema) validate(path string, v any) error {
	if v == nil {
		if s.Nullable {
			return nil
		}
		return fmt.Errorf("%s: null not allowed", path)
	}
	switch s.Type {
	case "object":
		m, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: expected object", path)
		}
		for _, r := range s.Required {
			if _, ok := m[r]; !ok {
				return fmt.Errorf("%s: missing %q", path, r)
			}
		}
		for k, val := range m {
			p, ok := s.Properties[k]
			if !ok {
				if s.AdditionalProperties {
					continue
				}
				return fmt.Errorf("%s: unexpected property %q", path, k)
			}
			if err := p.validate(path+"."+k, val); err != nil {
				return err
			}
		}
	case "array":
		a, ok := v.([]any)
		if !ok {
			return fmt.Errorf("%s: expected array", path)
		}
		if s.MaxItems != nil && len(a) > *s.MaxItems {
			return fmt.Errorf("%s: more than %d items", path, *s.MaxItems)
		}
		for i, e := range a {
			if err := s.Items.validate(fmt.Sprintf("%s[%d]", path, i), e); err != nil {
				return err
			}
		}
	case "string":
		str, ok := v.(string)
		if !ok {
			return fmt.Errorf("%s: expected string", path)
		}
		n := utf8.RuneCountInString(str)
		if s.MinLength != nil && n < *s.MinLength {
			return fmt.Errorf("%s: shorter than %d", path, *s.MinLength)
		}
		if s.MaxLength != nil && n > *s.MaxLength {
			return fmt.Errorf("%s: longer than %d", path, *s.MaxLength)
		}
		if len(s.Enum) > 0 {
			found := false
			for _, e := range s.Enum {
				if e == str {
					found = true
				}
			}
			if !found {
				return fmt.Errorf("%s: value not in enum", path)
			}
		}
		if s.re != nil && !s.re.MatchString(str) {
			return fmt.Errorf("%s: does not match pattern", path)
		}
	case "integer":
		num, ok := v.(json.Number)
		if !ok {
			return fmt.Errorf("%s: expected integer", path)
		}
		if strings.ContainsAny(string(num), ".eE") {
			return fmt.Errorf("%s: expected integer", path)
		}
		n, err := num.Int64()
		if err != nil {
			return fmt.Errorf("%s: integer out of range", path)
		}
		if s.Minimum != nil && n < *s.Minimum {
			return fmt.Errorf("%s: below minimum", path)
		}
		if s.Maximum != nil && n > *s.Maximum {
			return fmt.Errorf("%s: above maximum", path)
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("%s: expected boolean", path)
		}
	default:
		return fmt.Errorf("%s: schema not compiled", path)
	}
	return nil
}
