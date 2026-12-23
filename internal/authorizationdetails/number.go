package authorizationdetails

import (
	"encoding/json"
	"strconv"
	"strings"
)

// decimal returns the JSON number text in one spelling per value: the digits
// without outer zeros and a power of ten. It never goes through float64, which
// would make different large integers equal. The second return is false when
// text is no JSON number or its exponent is beyond int64.
func decimal(text string) (string, bool) {
	if !json.Valid([]byte(text)) {
		return "", false
	}
	mantissa, exponent, scaled := strings.Cut(strings.ToLower(text), "e")
	power := int64(0)
	if scaled {
		var err error
		if power, err = strconv.ParseInt(exponent, 10, 32); err != nil {
			return "", false
		}
	}
	unsigned := strings.TrimPrefix(mantissa, "-")
	whole, fraction, _ := strings.Cut(unsigned, ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	significant := strings.TrimRight(digits, "0")
	if significant == "" {
		return "0", true
	}
	power += int64(len(digits)-len(significant)) - int64(len(fraction))
	sign := mantissa[:len(mantissa)-len(unsigned)]
	return sign + significant + "e" + strconv.FormatInt(power, 10), true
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
	sent, ok := decimal(n.String())
	kept, _ := decimal(strconv.FormatFloat(f, 'e', -1, 64))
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
