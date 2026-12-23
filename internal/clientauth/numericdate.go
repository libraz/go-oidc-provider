package clientauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"time"
)

// maxNumericDate (9999-12-31T23:59:59Z) bounds a NumericDate before it is
// converted to an integer, so an absurd value cannot overflow.
const maxNumericDate = 253402300799

// ParseNumericDate decodes an RFC 7519 §2 NumericDate, which may carry a
// fraction. Absent or JSON null reports present=false; a non-number, or a
// value that is not positive or lies past year 9999, is an error.
func ParseNumericDate(raw json.RawMessage) (at time.Time, present bool, err error) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return time.Time{}, false, nil
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil {
		return time.Time{}, true, errors.New("authn: NumericDate is not a number")
	}
	if f <= 0 || f > maxNumericDate {
		return time.Time{}, true, errors.New("authn: NumericDate out of range")
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)).UTC(), true, nil
}
