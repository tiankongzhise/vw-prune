package vault

import (
	"errors"
	"math"
)

// Minimal definite-length CBOR codec (RFC 8949) sufficient for COSE_Encrypt0 and
// COSE CoseKey structures. Pure stdlib; zero external dependencies.

type cborKV struct {
	k any
	v any
}

type cborMap []cborKV

func (m cborMap) getInt(label int64) (any, bool) {
	for _, kv := range m {
		if n, ok := kv.k.(int64); ok && n == label {
			return kv.v, true
		}
	}
	return nil, false
}

func (m cborMap) getStr(key string) (any, bool) {
	for _, kv := range m {
		if s, ok := kv.k.(string); ok && s == key {
			return kv.v, true
		}
	}
	return nil, false
}

type cborReader struct {
	b   []byte
	pos int
}

func (r *cborReader) readByte() (byte, error) {
	if r.pos >= len(r.b) {
		return 0, errors.New("cbor: unexpected end of input")
	}
	v := r.b[r.pos]
	r.pos++
	return v, nil
}

func (r *cborReader) readN(n uint64) ([]byte, error) {
	if n > uint64(len(r.b)-r.pos) {
		return nil, errors.New("cbor: length exceeds remaining input")
	}
	out := r.b[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return out, nil
}

func (r *cborReader) readHead() (byte, uint64, error) {
	ib, err := r.readByte()
	if err != nil {
		return 0, 0, err
	}
	major := ib >> 5
	ai := ib & 0x1f
	switch {
	case ai < 24:
		return major, uint64(ai), nil
	case ai == 24:
		b, err := r.readN(1)
		if err != nil {
			return 0, 0, err
		}
		return major, uint64(b[0]), nil
	case ai == 25:
		b, err := r.readN(2)
		if err != nil {
			return 0, 0, err
		}
		return major, uint64(b[0])<<8 | uint64(b[1]), nil
	case ai == 26:
		b, err := r.readN(4)
		if err != nil {
			return 0, 0, err
		}
		return major, uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3]), nil
	case ai == 27:
		b, err := r.readN(8)
		if err != nil {
			return 0, 0, err
		}
		var v uint64
		for i := 0; i < 8; i++ {
			v = v<<8 | uint64(b[i])
		}
		return major, v, nil
	default:
		return 0, 0, errors.New("cbor: indefinite or unsupported additional info")
	}
}

func parseCBOR(data []byte) (any, error) {
	r := &cborReader{b: data}
	v, err := r.readValue(0)
	if err != nil {
		return nil, err
	}
	if r.pos != len(data) {
		return nil, errors.New("cbor: trailing bytes after value")
	}
	return v, nil
}

func (r *cborReader) readValue(depth int) (any, error) {
	if depth > 16 {
		return nil, errors.New("cbor: nesting depth exceeded")
	}
	major, val, err := r.readHead()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0: // unsigned int
		if val > math.MaxInt64 {
			return nil, errors.New("cbor: uint64 overflow")
		}
		return int64(val), nil
	case 1: // negative int: -1 - val
		if val > math.MaxInt64 {
			return nil, errors.New("cbor: negative int overflow")
		}
		return -1 - int64(val), nil
	case 2: // byte string
		b, err := r.readN(val)
		if err != nil {
			return nil, err
		}
		out := make([]byte, len(b))
		copy(out, b)
		return out, nil
	case 3: // text string
		b, err := r.readN(val)
		if err != nil {
			return nil, err
		}
		return string(b), nil
	case 4: // array
		if val > 65536 {
			return nil, errors.New("cbor: array too large")
		}
		arr := make([]any, 0, int(val))
		for i := uint64(0); i < val; i++ {
			item, err := r.readValue(depth + 1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, item)
		}
		return arr, nil
	case 5: // map
		if val > 65536 {
			return nil, errors.New("cbor: map too large")
		}
		m := make(cborMap, 0, int(val))
		for i := uint64(0); i < val; i++ {
			k, err := r.readValue(depth + 1)
			if err != nil {
				return nil, err
			}
			v, err := r.readValue(depth + 1)
			if err != nil {
				return nil, err
			}
			m = append(m, cborKV{k: k, v: v})
		}
		return m, nil
	case 6: // semantic tag -> unwrap inner value
		return r.readValue(depth + 1)
	default: // major 7 simple values / bool / null
		if val == 22 || val == 23 {
			return nil, nil
		}
		return int64(val), nil
	}
}

func cborHeadBytes(major byte, val uint64) []byte {
	switch {
	case val < 24:
		return []byte{major<<5 | byte(val)}
	case val <= 0xff:
		return []byte{major<<5 | 24, byte(val)}
	case val <= 0xffff:
		return []byte{major<<5 | 25, byte(val >> 8), byte(val)}
	default:
		return []byte{major<<5 | 26, byte(val >> 24), byte(val >> 16), byte(val >> 8), byte(val)}
	}
}

func cborIntBytes(n int64) []byte {
	if n >= 0 {
		return cborHeadBytes(0, uint64(n))
	}
	return cborHeadBytes(1, uint64(-1-n))
}

func cborBytesValue(b []byte) []byte {
	out := cborHeadBytes(2, uint64(len(b)))
	return append(out, b...)
}

func cborTextValue(s string) []byte {
	out := cborHeadBytes(3, uint64(len(s)))
	return append(out, []byte(s)...)
}

func cborArrayValues(items ...[]byte) []byte {
	out := cborHeadBytes(4, uint64(len(items)))
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

func cborMapValues(kvs []cborKV) []byte {
	out := cborHeadBytes(5, uint64(len(kvs)))
	for _, kv := range kvs {
		switch k := kv.k.(type) {
		case int64:
			out = append(out, cborIntBytes(k)...)
		case string:
			out = append(out, cborTextValue(k)...)
		}
		switch v := kv.v.(type) {
		case int64:
			out = append(out, cborIntBytes(v)...)
		case []byte:
			out = append(out, cborBytesValue(v)...)
		case string:
			out = append(out, cborTextValue(v)...)
		case []any:
			rawItems := make([][]byte, 0, len(v))
			for _, el := range v {
				if n, ok := el.(int64); ok {
					rawItems = append(rawItems, cborIntBytes(n))
				}
			}
			out = append(out, cborArrayValues(rawItems...)...)
		}
	}
	return out
}
