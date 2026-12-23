package redact_test

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/redact"
)

type secretValuer struct{}

func (secretValuer) LogValue() slog.Value {
	return slog.GroupValue(slog.String("client_secret", "s3cr3t"), slog.String("kind", "store"))
}

// TestWrapHandler_ReachesNestedValues pins that a value hidden behind a
// [slog.LogValuer] or a group with a sensitive name is redacted, on the
// record path and on the WithAttrs path alike.
func TestWrapHandler_ReachesNestedValues(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		attr slog.Attr
		keep string
	}{
		{"log-valuer", slog.Any("err", secretValuer{}), "store"},
		{"log-valuer-in-group", slog.Group("outer", slog.Any("err", secretValuer{})), "store"},
		{"sensitive-group-name", slog.Group("code", slog.String("value", "s3cr3t")), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for path, log := range map[string]func(*slog.Logger){
				"record":     func(l *slog.Logger) { l.Info("m", tc.attr) },
				"with-attrs": func(l *slog.Logger) { l.With(tc.attr).Info("m") },
			} {
				var buf bytes.Buffer
				log(slog.New(redact.WrapHandler(slog.NewJSONHandler(&buf, nil))))
				if out := buf.String(); strings.Contains(out, "s3cr3t") || !strings.Contains(out, redact.Sentinel) {
					t.Errorf("%s: secret not redacted: %s", path, out)
				} else if !strings.Contains(out, tc.keep) {
					t.Errorf("%s: benign sibling lost: %s", path, out)
				}
			}
		})
	}
}

// TestMask_SplitsOnLineBreaks pins that a pair starting a new line is
// recognised: a multi-line error message carries them.
func TestMask_SplitsOnLineBreaks(t *testing.T) {
	t.Parallel()

	for _, sep := range []string{"\n", "\r\n"} {
		in := "upstream rejected" + sep + "code=SECRET" + sep + "state=OTHER"
		want := "upstream rejected" + sep + "code=" + redact.Sentinel + sep + "state=" + redact.Sentinel
		if got := redact.Mask(in); got != want {
			t.Errorf("Mask(%q) = %q, want %q", in, got, want)
		}
	}
}
