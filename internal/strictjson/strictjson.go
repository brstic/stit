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
)

// MaxDepth bounds nesting so that a hostile document cannot exhaust the stack.
const MaxDepth = 64

var (
	ErrDuplicateKey = errors.New("strictjson: duplicate object key")
	ErrTrailingData = errors.New("strictjson: trailing data after JSON value")
	ErrTooDeep      = errors.New("strictjson: nesting too deep")
)

// Validate checks structure only: one JSON value, no duplicate keys, bounded
// depth.
func Validate(data []byte) error {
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
			if _, dup := seen[key]; dup {
				return fmt.Errorf("%w: %q", ErrDuplicateKey, key)
			}
			seen[key] = struct{}{}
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
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	return dec.Decode(v)
}

// UnmarshalLoose validates structure (duplicates, depth, trailing data) but
// tolerates unknown fields. It is used for forward compatible claims where the
// signer is already trusted.
func UnmarshalLoose(data []byte, v any) error {
	if err := Validate(data); err != nil {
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
