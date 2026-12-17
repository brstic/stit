// Package canon produces a canonical JSON encoding used wherever STIT hashes
// or signs structured data: operation parameters, policy content, audit
// events. The encoding is the subset of RFC 8785 (JCS) that every supported
// language can reproduce byte for byte:
//
//   - object keys sorted by UTF-16 code units, no insignificant whitespace
//   - strings escaped minimally (\" \\ \b \f \n \r \t and \u00xx for other
//     control characters), all other characters emitted as UTF-8
//   - numbers must be integers in the interoperable range ±(2^53-1);
//     fractions and exponents are rejected instead of normalised
//
// Rejecting floats is deliberate: amounts are carried as integer minor units
// and no two runtimes agree on float formatting without a full ES6 number
// serializer.
package canon

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/brstic/stit/internal/strictjson"
)

const maxSafeInt = 1<<53 - 1

var (
	ErrFloat       = errors.New("canon: non-integer numbers are not allowed")
	ErrRange       = errors.New("canon: integer outside the interoperable range")
	ErrInvalidUTF8 = errors.New("canon: invalid UTF-8 in string")
	ErrType        = errors.New("canon: unsupported type")
)

// Marshal encodes a generic JSON value (as produced by strictjson.Generic or
// built from map[string]any, []any, string, bool, nil and integer types).
func Marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := write(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// MarshalValue canonicalises any Go value that encoding/json can encode.
func MarshalValue(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return Canonicalize(raw)
}

// Canonicalize re-encodes an arbitrary JSON document canonically.
func Canonicalize(raw []byte) ([]byte, error) {
	g, err := strictjson.Generic(raw)
	if err != nil {
		return nil, err
	}
	return Marshal(g)
}

// Hash returns the lowercase hex SHA-256 of the canonical encoding.
func Hash(v any) (string, error) {
	b, err := Marshal(v)
	if err != nil {
		return "", err
	}
	return HashBytes(b), nil
}

// HashValue is Hash for arbitrary Go values.
func HashValue(v any) (string, error) {
	b, err := MarshalValue(v)
	if err != nil {
		return "", err
	}
	return HashBytes(b), nil
}

// HashBytes returns the lowercase hex SHA-256 of b.
func HashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func write(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		return writeString(b, x)
	case json.Number:
		return writeNumber(b, string(x))
	case int:
		return writeInt(b, int64(x))
	case int32:
		return writeInt(b, int64(x))
	case int64:
		return writeInt(b, x)
	case uint32:
		return writeInt(b, int64(x))
	case uint64:
		if x > maxSafeInt {
			return ErrRange
		}
		return writeInt(b, int64(x))
	case float64:
		if x != float64(int64(x)) {
			return ErrFloat
		}
		return writeInt(b, int64(x))
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := write(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case []string:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeString(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeString(b, k); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := write(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case map[string]string:
		m := make(map[string]any, len(x))
		for k, s := range x {
			m[k] = s
		}
		return write(b, m)
	default:
		return fmt.Errorf("%w: %T", ErrType, v)
	}
	return nil
}

func writeInt(b *bytes.Buffer, n int64) error {
	if n > maxSafeInt || n < -maxSafeInt {
		return ErrRange
	}
	b.WriteString(strconv.FormatInt(n, 10))
	return nil
}

func writeNumber(b *bytes.Buffer, s string) error {
	if strings.ContainsAny(s, ".eE") {
		return ErrFloat
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return ErrRange
	}
	return writeInt(b, n)
}

const hexDigits = "0123456789abcdef"

func writeString(b *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return ErrInvalidUTF8
	}
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				b.WriteString(`\u00`)
				b.WriteByte(hexDigits[c>>4])
				b.WriteByte(hexDigits[c&0xf])
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
	return nil
}

func lessUTF16(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}
