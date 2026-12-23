package redact_test

import (
	"bytes"
	"errors"
	"log/slog"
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
		{"mysql without an address", "op:pw1@/op: refused", "op:[REDACTED]@/op: refused"},
		{"mysql socket", "op:pw1@unix(/tmp/s)/op", "op:[REDACTED]@unix(/tmp/s)/op"},
		{"quoted url, password with a space", `parse "postgres://op:p w@db/op": bad`, `parse "postgres://op:[REDACTED]@db/op": bad`},
		{"prose", "wrong password: pw1, retry", "wrong password: [REDACTED], retry"},
		{"spaced equals", "secret = pw1 host = db", "secret = [REDACTED] host = db"},
		{"quoted keyword", "user=op password='p \\' w' host=db", "user=op password=[REDACTED] host=db"},
		{"json", `{"password":"p \" w","code": "c1","host":"db"}`, `{"password":"[REDACTED]","code": "[REDACTED]","host":"db"}`},
		{"no secret, password", "password authentication failed for user", "password authentication failed for user"},
		{"no secret, code", "exit code: 42, id_token: expired", "exit code: 42, id_token: expired"},
		{"no password", "https://op@db.example/x", "https://op@db.example/x"},
		{"port and path", "https://rp.example/cb/@me:1", "https://rp.example/cb/@me:1"},
		{"mail address", "sub: user@example.com", "sub: user@example.com"},
		{"quoted words", `dial "db:1": user "a@b" refused`, `dial "db:1": user "a@b" refused`},
		{"lone quote", `it"s op:pw1@tcp(db)/op`, `it"s op:[REDACTED]@tcp(db)/op`},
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

// silentError is an error whose nil pointer cannot be asked for its text.
type silentError struct{ text string }

func (e *silentError) Error() string { return e.text }

func TestWrapHandler_MasksSecretsInText(t *testing.T) {
	t.Parallel()

	const dsn, masked = "dial op:pw1@tcp(db)/op", "dial op:[REDACTED]@tcp(db)/op"
	var out bytes.Buffer
	logger := slog.New(redact.WrapHandler(slog.NewJSONHandler(&out, nil))).With("target", dsn, "cause", errors.New(dsn))
	logger.Error(dsn, "err", errors.New(dsn), "text", dsn, "n", 7, slog.Group("g", "err", errors.New(dsn)),
		"none", nil, "nil_err", (*silentError)(nil))

	rec := decodeJSON(t, out.Bytes())
	for _, key := range []string{"msg", "target", "cause", "err", "text"} {
		if rec[key] != masked {
			t.Errorf("%s = %v, want %q", key, rec[key], masked)
		}
	}
	if group, _ := rec["g"].(map[string]any); group["err"] != masked {
		t.Errorf("g.err = %v, want %q", rec["g"], masked)
	}
	if rec["n"] != 7.0 || rec["none"] != nil {
		t.Errorf("other values changed: %v", rec)
	}
}
