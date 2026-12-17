// Package strictjson decodes JSON while rejecting the ambiguities that the
// standard library silently accepts: duplicate object keys, trailing data,
// unknown struct fields and unbounded nesting. Two parsers that disagree about
// a duplicate key are a classic authorization bypass, so every security
// relevant document in STIT goes through this package.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxDepth bounds nesting so that a hostile document cannot exhaust the stack.
const MaxDepth = 64

var (
	ErrDuplicateKey = errors.New("strictjson: duplicate object key")
	ErrTrailingData = errors.New("strictjson: trailing data after JSON value")
	ErrTooDeep      = errors.New("strictjson: nesting too deep")
	ErrEncoding     = errors.New("strictjson: invalid UTF-8 or unpaired surrogate")
	ErrFieldCase    = errors.New("strictjson: member name differs from the field only by case")
	ErrNull         = errors.New("strictjson: null where a value is required")
)

// fold maps a key to a form in which names that differ only by case are
// equal. encoding/json matches struct fields case-insensitively, so two such
// members would both be bound to the same field and the last one would win.
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		min := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < min {
				min = f
			}
		}
		return min
	}, s)
}

// checkEncoding rejects input that is not valid UTF-8 and escaped surrogates
// that do not form a pair. The standard decoder replaces both with U+FFFD,
// which makes two different documents equal after decoding.
func checkEncoding(data []byte) error {
	if !utf8.Valid(data) {
		return ErrEncoding
	}
	hex4 := func(b []byte) (int, bool) {
		if len(b) < 4 {
			return 0, false
		}
		n := 0
		for _, c := range b[:4] {
			switch {
			case c >= '0' && c <= '9':
				n = n<<4 | int(c-'0')
			case c >= 'a' && c <= 'f':
				n = n<<4 | int(c-'a'+10)
			case c >= 'A' && c <= 'F':
				n = n<<4 | int(c-'A'+10)
			default:
				return 0, false
			}
		}
		return n, true
	}
	in := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !in {
			in = c == '"'
			continue
		}
		switch c {
		case '"':
			in = false
		case '\\':
			i++
			if i < len(data) && data[i] == 'u' {
				n, ok := hex4(data[i+1:])
				if !ok {
					return ErrEncoding
				}
				i += 4
				switch {
				case n >= 0xDC00 && n <= 0xDFFF:
					return ErrEncoding
				case n >= 0xD800 && n <= 0xDBFF:
					if i+2 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
						return ErrEncoding
					}
					lo, ok := hex4(data[i+3:])
					if !ok || lo < 0xDC00 || lo > 0xDFFF {
						return ErrEncoding
					}
					i += 6
				}
			}
		}
	}
	return nil
}

// Validate checks structure only: one JSON value, no duplicate keys, bounded
// depth.
func Validate(data []byte) error {
	if err := checkEncoding(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walk(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrTrailingData
	}
	return nil
}

func walk(dec *json.Decoder, depth int) error {
	if depth > MaxDepth {
		return ErrTooDeep
	}
	tok, err := dec.Token()
	if err != nil {
		if err == io.EOF {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]struct{}{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kt.(string)
			if !ok {
				return fmt.Errorf("strictjson: object key is not a string")
			}
			// Names that differ only by case count as duplicates.
			if _, dup := seen[fold(key)]; dup {
				return fmt.Errorf("%w: %q", ErrDuplicateKey, key)
			}
			seen[fold(key)] = struct{}{}
			if err := walk(dec, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		for dec.More() {
			if err := walk(dec, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return fmt.Errorf("strictjson: unexpected delimiter %q", delim)
}

// Unmarshal validates data and decodes it into v. Unknown fields are an error.
func Unmarshal(data []byte, v any) error {
	if err := Validate(data); err != nil {
		return err
	}
	if err := checkShape(data, v, false); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	return dec.Decode(v)
}

var rawMessageType = reflect.TypeOf(json.RawMessage(nil))

// checkShape walks the document next to the Go type it is decoded into and
// rejects what the standard decoder would quietly accept: a member whose name
// matches a field only when case is ignored, and null where the field cannot
// express absence.
func checkShape(data []byte, v any, loose bool) error {
	t := reflect.TypeOf(v)
	if t == nil || t.Kind() != reflect.Pointer {
		return nil
	}
	var doc any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return err
	}
	return shape(t.Elem(), doc, loose, true)
}

func shape(t reflect.Type, doc any, loose, top bool) error {
	if t == rawMessageType {
		return nil
	}
	switch t.Kind() {
	case reflect.Pointer:
		if doc == nil {
			return nil
		}
		return shape(t.Elem(), doc, loose, false)
	case reflect.Interface:
		return nil
	case reflect.Struct:
		obj, ok := doc.(map[string]any)
		if !ok {
			if doc == nil {
				return ErrNull
			}
			return nil // the decoder reports the type error
		}
		fields := map[string]reflect.StructField{}
		folded := map[string]string{}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			if name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			fields[name] = f
			folded[fold(name)] = name
		}
		for key, val := range obj {
			f, exact := fields[key]
			if !exact {
				if _, almost := folded[fold(key)]; almost {
					return fmt.Errorf("%w: %q", ErrFieldCase, key)
				}
				continue // unknown: the decoder decides (strict) or ignores (loose)
			}
			if err := shape(f.Type, val, loose, false); err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
		}
		return nil
	case reflect.Slice, reflect.Array:
		arr, ok := doc.([]any)
		if !ok {
			return nil
		}
		for _, x := range arr {
			if err := shape(t.Elem(), x, loose, false); err != nil {
				return err
			}
		}
		return nil
	case reflect.Map:
		obj, ok := doc.(map[string]any)
		if !ok {
			return nil
		}
		for _, x := range obj {
			if err := shape(t.Elem(), x, loose, false); err != nil {
				return err
			}
		}
		return nil
	default:
		if doc == nil {
			return ErrNull
		}
		return nil
	}
}

// UnmarshalLoose validates structure (duplicates, depth, trailing data) but
// tolerates unknown fields. It is used for forward compatible claims where the
// signer is already trusted.
func UnmarshalLoose(data []byte, v any) error {
	if err := Validate(data); err != nil {
		return err
	}
	if err := checkShape(data, v, true); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(v)
}

// Generic decodes into map[string]any / []any / string / json.Number / bool /
// nil after validation.
func Generic(data []byte) (any, error) {
	var v any
	if err := UnmarshalLoose(data, &v); err != nil {
		return nil, err
	}
	return v, nil
}
