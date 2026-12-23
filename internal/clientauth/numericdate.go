package clientauth

import (
	"encoding/json"
	"time"

	"github.com/libraz/go-oidc-provider/internal/jose"
)

// ParseNumericDate is [jose.ParseNumericDate].
func ParseNumericDate(raw json.RawMessage) (at time.Time, present bool, err error) {
	return jose.ParseNumericDate(raw)
}
