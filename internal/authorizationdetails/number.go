package authorizationdetails

import (
	"encoding/json"
	"strconv"
	"strings"
)

// number is the exact value of a JSON number: digits without outer zeros, times
// ten to the power. Zero has no digits, no sign and power 0, so equal values are
// equal structs. It never goes through float64, which would make different
// large integers equal.
type number struct {
	negative bool
	digits   string
	power    int64
}

// parseNumber reads JSON number text. The second return is false when text is no
// JSON number or its exponent does not fit 32 bits.
func parseNumber(text string) (number, bool) {
	if !json.Valid([]byte(text)) {
		return number{}, false
	}
	unsigned := strings.TrimPrefix(text, "-")
	mantissa, exponent, scaled := strings.Cut(strings.ToLower(unsigned), "e")
	power := int64(0)
	if scaled {
		var err error
		if power, err = strconv.ParseInt(exponent, 10, 32); err != nil {
			return number{}, false
		}
	}
	whole, fraction, _ := strings.Cut(mantissa, ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	significant := strings.TrimRight(digits, "0")
	if significant == "" {
		return number{}, true
	}
	return number{
		negative: len(unsigned) < len(text),
		digits:   significant,
		power:    power + int64(len(digits)-len(significant)) - int64(len(fraction)),
	}, true
}

// [number.String] writes a value without an exponent up to this many digits
// before the decimal point, or with fewer zeros than this right after it.
const (
	maxPlainWhole = 21
	maxPlainZeros = 6
)

// String is the canonical spelling: the one RFC 8785 §3.2.2.3 takes from
// ECMAScript, with every digit kept instead of rounding to a float64.
func (n number) String() string {
	// point is the position of the decimal point relative to the first digit.
	point := int64(len(n.digits)) + n.power
	if point <= maxPlainWhole && point > -maxPlainZeros {
		return n.plain(point)
	}
	out := n.sign() + n.digits[:1]
	if len(n.digits) > 1 {
		out += "." + n.digits[1:]
	}
	if point > 0 {
		return out + "e+" + strconv.FormatInt(point-1, 10)
	}
	return out + "e" + strconv.FormatInt(point-1, 10)
}

func (n number) plain(point int64) string {
	switch {
	case n.digits == "":
		return "0"
	case n.power >= 0:
		return n.sign() + n.digits + strings.Repeat("0", int(n.power))
	case point > 0:
		return n.sign() + n.digits[:point] + "." + n.digits[point:]
	default:
		return n.sign() + "0." + strings.Repeat("0", int(-point)) + n.digits
	}
}

// plainLen is the length of the value written without an exponent, as
// PostgreSQL keeps it.
func (n number) plainLen() int64 {
	size := int64(len(n.sign()) + len(n.digits))
	switch point := int64(len(n.digits)) + n.power; {
	case n.digits == "":
		return int64(len("0"))
	case n.power >= 0:
		return size + n.power
	case point > 0:
		return size + int64(len("."))
	default:
		return size + int64(len("0.")) - point
	}
}

func (n number) sign() string {
	if n.negative {
		return "-"
	}
	return ""
}

// storable reports whether every shipped store returns the number unchanged: an
// integer in plain digits that fits int64, or a value whose shortest float64
// spelling is the same decimal. MySQL keeps any other number as a double.
func storable(n json.Number) bool {
	if _, err := strconv.ParseInt(n.String(), 10, 64); err == nil {
		return true
	}
	f, err := n.Float64()
	if err != nil {
		return false
	}
	sent, ok := parseNumber(n.String())
	kept, _ := parseNumber(strconv.FormatFloat(f, 'e', -1, 64))
	return ok && sent == kept
}

// holdsOnlyStorableNumbers applies [storable] to every number in v.
func holdsOnlyStorableNumbers(v any) bool {
	switch v := v.(type) {
	case json.Number:
		return storable(v)
	case map[string]any:
		for _, member := range v {
			if !holdsOnlyStorableNumbers(member) {
				return false
			}
		}
	case []any:
		for _, item := range v {
			if !holdsOnlyStorableNumbers(item) {
				return false
			}
		}
	}
	return true
}

// Canonical returns a deep copy of elems with every number in its canonical
// spelling, see [number.String]. A store may respell a number, so records are
// passed through it when they are read as well as before they are written.
func Canonical(elems []map[string]any) []map[string]any {
	if elems == nil {
		return nil
	}
	out := make([]map[string]any, len(elems))
	for i, el := range elems {
		if el != nil {
			out[i], _ = canonical(el, nil).(map[string]any)
		}
	}
	return out
}

// canonical returns a copy of v with every number in its canonical spelling, and
// adds to expansion, unless nil, what each would grow by without an exponent.
// float64 is what a store that decodes without [json.Decoder.UseNumber] yields.
func canonical(v any, expansion *int64) any {
	switch v := v.(type) {
	case json.Number:
		return canonicalNumber(v, expansion)
	case float64:
		return canonicalNumber(json.Number(strconv.FormatFloat(v, 'e', -1, 64)), expansion)
	case map[string]any:
		out := make(map[string]any, len(v))
		for name, member := range v {
			out[name] = canonical(member, expansion)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = canonical(item, expansion)
		}
		return out
	}
	return v
}

func canonicalNumber(sent json.Number, expansion *int64) json.Number {
	n, ok := parseNumber(sent.String())
	if !ok {
		return sent
	}
	spelling := n.String()
	if expansion != nil {
		*expansion += max(n.plainLen()-int64(len(spelling)), 0)
	}
	return json.Number(spelling)
}
