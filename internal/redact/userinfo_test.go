package redact_test

import (
	"testing"

	"github.com/libraz/go-oidc-provider/internal/redact"
)

func TestMask_HidesThePasswordOfADSN(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, in, want string }{
		{"url", "dial postgres://op:pw1@db.example:5432/op: refused", "dial postgres://op:[REDACTED]@db.example:5432/op: refused"},
		{"url with a query", "postgres://op:pw1@db/op?sslmode=off", "postgres://op:[REDACTED]@db/op?sslmode=off"},
		{"quoted, unescaped slash", `parse "postgres://op:p/w#1@db/op": invalid port`, `parse "postgres://op:[REDACTED]@db/op": invalid port`},
		{"password with an at sign", "redis://:p@w@cache:6379", "redis://:[REDACTED]@cache:6379"},
		{"mysql", "op:p&w=1@tcp(db:3306)/op: refused", "op:[REDACTED]@tcp(db:3306)/op: refused"},
		{"keyword", "host=db user=op password=pw1 dbname=op", "host=db user=op password=[REDACTED] dbname=op"},
		{"token", "conflict on refresh_token=rt-1, retry", "conflict on refresh_token=[REDACTED], retry"},
		{"two", "a://u:x@h b://v:y@i", "a://u:[REDACTED]@h b://v:[REDACTED]@i"},
		{"no password", "https://op@db.example/x", "https://op@db.example/x"},
		{"port and path", "https://rp.example/cb/@me:1", "https://rp.example/cb/@me:1"},
		{"mail address", "sub: user@example.com", "sub: user@example.com"},
		{"address", "dial tcp 10.1.2.3:5432: refused", "dial tcp 10.1.2.3:5432: refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := redact.Mask(tc.in); got != tc.want {
				t.Errorf("Mask(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if once := redact.Mask(tc.in); redact.Mask(once) != once {
				t.Errorf("a second Mask changes %q", once)
			}
		})
	}
}
