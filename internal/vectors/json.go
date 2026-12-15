package vectors

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Kind is the JSON type of a Value.
type Kind int

const (
	Null Kind = iota
	String
	Number
	Bool
	Object
	Array
)

// Value is a JSON value that keeps object keys in file order, so vectors are
// shown the way their authors wrote them.
type Value struct {
	Kind   Kind
	Str    string // String: the text. Number, Bool: the literal.
	Fields []Field
	Items  []Value
}

// Field is one key of an Object.
type Field struct {
	Key string
	Val Value
}

// Get returns the value of key in an Object.
func (v Value) Get(key string) (Value, bool) {
	for _, f := range v.Fields {
		if f.Key == key {
			return f.Val, true
		}
	}
	return Value{}, false
}

// Scalar reports whether v is not an Object or Array.
func (v Value) Scalar() bool { return v.Kind != Object && v.Kind != Array }

// Text is the display form of a scalar.
func (v Value) Text() string {
	if v.Kind == Null {
		return "null"
	}
	return v.Str
}

// ParseValue reads one JSON document.
func ParseValue(r io.Reader) (Value, error) {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	return parseValue(dec, 0)
}

// maxDepth bounds how deep a value may nest. Wycheproof's files go five
// deep. Without a bound, a small file of nothing but brackets costs memory
// and time in the square of its size once it is indented.
const maxDepth = 64

func parseValue(dec *json.Decoder, depth int) (Value, error) {
	if depth > maxDepth {
		return Value{}, fmt.Errorf("nested more than %d deep", maxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return Value{}, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			v := Value{Kind: Object}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return Value{}, err
				}
				key, ok := kt.(string)
				if !ok {
					return Value{}, fmt.Errorf("object key is %T, not a string", kt)
				}
				val, err := parseValue(dec, depth+1)
				if err != nil {
					return Value{}, err
				}
				v.Fields = append(v.Fields, Field{key, val})
			}
			_, err := dec.Token() // }
			return v, err
		case '[':
			v := Value{Kind: Array}
			for dec.More() {
				val, err := parseValue(dec, depth+1)
				if err != nil {
					return Value{}, err
				}
				v.Items = append(v.Items, val)
			}
			_, err := dec.Token() // ]
			return v, err
		}
		return Value{}, fmt.Errorf("unexpected %q", t)
	case string:
		return Value{Kind: String, Str: t}, nil
	case json.Number:
		return Value{Kind: Number, Str: t.String()}, nil
	case bool:
		return Value{Kind: Bool, Str: fmt.Sprint(t)}, nil
	case nil:
		return Value{Kind: Null}, nil
	}
	return Value{}, fmt.Errorf("unexpected token %v", tok)
}

// JSON renders v as indented JSON, keys in their original order.
func (v Value) JSON() string {
	var b strings.Builder
	v.write(&b, 0)
	return b.String()
}

// Compact renders v as JSON on one line, keys in their original order.
func (v Value) Compact() string {
	var b bytes.Buffer
	if err := json.Compact(&b, []byte(v.JSON())); err != nil {
		return v.JSON()
	}
	return b.String()
}

func quote(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}

func (v Value) write(b *strings.Builder, depth int) {
	pad := strings.Repeat("  ", depth+1)
	switch v.Kind {
	case Null:
		b.WriteString("null")
	case String:
		b.WriteString(quote(v.Str))
	case Number, Bool:
		b.WriteString(v.Str)
	case Object:
		if len(v.Fields) == 0 {
			b.WriteString("{}")
			return
		}
		b.WriteString("{\n")
		for i, f := range v.Fields {
			b.WriteString(pad + quote(f.Key) + ": ")
			f.Val.write(b, depth+1)
			if i < len(v.Fields)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		b.WriteString(strings.Repeat("  ", depth) + "}")
	case Array:
		if len(v.Items) == 0 {
			b.WriteString("[]")
			return
		}
		b.WriteString("[\n")
		for i, it := range v.Items {
			b.WriteString(pad)
			it.write(b, depth+1)
			if i < len(v.Items)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		b.WriteString(strings.Repeat("  ", depth) + "]")
	}
}

// Flat is one scalar reached by walking a Value, with its dotted path.
type Flat struct {
	Path string
	Val  Value
}

// Flatten lists the scalars under fields, depth first, with paths like
// publicKey.curve and pubkeys[2]. Empty containers are kept as "{}" or "[]".
func Flatten(fields []Field) []Flat {
	var out []Flat
	var walk func(path string, v Value)
	walk = func(path string, v Value) {
		switch v.Kind {
		case Object:
			if len(v.Fields) == 0 {
				out = append(out, Flat{path, Value{Kind: Bool, Str: "{}"}})
			}
			for _, f := range v.Fields {
				p := f.Key
				if path != "" {
					p = path + "." + f.Key
				}
				walk(p, f.Val)
			}
		case Array:
			if len(v.Items) == 0 {
				out = append(out, Flat{path, Value{Kind: Bool, Str: "[]"}})
			}
			for i, it := range v.Items {
				walk(fmt.Sprintf("%s[%d]", path, i), it)
			}
		default:
			out = append(out, Flat{path, v})
		}
	}
	walk("", Value{Kind: Object, Fields: fields})
	return out
}
