package panicsafe_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/panicsafe"
)

const secret = "secret-in-the-panic"

func TestDo_ReturnsWhatTheWorkReturns(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&out, nil))
	want := errors.New("refused")
	if err := panicsafe.Do(t.Context(), logger, "work", func() error { return want }); !errors.Is(err, want) || errors.Is(err, panicsafe.ErrPanic) {
		t.Errorf("err = %v, want %v", err, want)
	}
	if err := panicsafe.Do(t.Context(), logger, "work", func() error { return nil }); err != nil {
		t.Errorf("err = %v, want nil", err)
	}
	if out.Len() != 0 {
		t.Errorf("logged without a panic: %s", out.String())
	}
}

// TestDo_ReportsAPanicByItsTypeOnly: the panic value may quote a secret.
func TestDo_ReportsAPanicByItsTypeOnly(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		work func() error
		kind string
	}{
		"text":  {func() error { panic(secret) }, "string"},
		"error": {func() error { panic(errors.New(secret)) }, "*errors.errorString"},
		"nil":   {func() error { panic(nil) }, "*runtime.PanicNilError"},
		"nil dereference": {func() error {
			var p *struct{ err error }
			return p.err
		}, "runtime.errorString"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			err := panicsafe.Do(t.Context(), slog.New(slog.NewTextHandler(&out, nil)), "one delivery", tc.work)
			if !errors.Is(err, panicsafe.ErrPanic) {
				t.Fatalf("err = %v, want ErrPanic", err)
			}
			line := out.String()
			for _, want := range []string{"one delivery", tc.kind} {
				if !strings.Contains(err.Error(), want) || !strings.Contains(line, want) {
					t.Errorf("err = %q, line = %q, want both to name %q", err, line, want)
				}
			}
			if strings.Contains(err.Error()+line, secret) || strings.Count(line, "\n") != 1 {
				t.Errorf("err = %q, line = %q, want one line without the panic value", err, line)
			}
		})
	}
}

func panicsByCall() error { panic(secret) }

func panicsByFault() error {
	var p *struct{ err error }
	return p.err
}

// TestDo_LogsWhereItPanicked: without the place an operator cannot find the
// fault, whether the code calls panic or the runtime raises it.
func TestDo_LogsWhereItPanicked(t *testing.T) {
	t.Parallel()
	for name, work := range map[string]func() error{"panicsByCall": panicsByCall, "panicsByFault": panicsByFault} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			_ = panicsafe.Do(t.Context(), slog.New(slog.NewJSONHandler(&out, nil)), "work", func() error { return work() })
			var line struct{ Function, Source string }
			if err := json.Unmarshal(out.Bytes(), &line); err != nil {
				t.Fatalf("line %q: %v", out.String(), err)
			}
			if !strings.HasSuffix(line.Function, "."+name) || !strings.Contains(line.Source, "panicsafe_test.go:") {
				t.Errorf("function = %q, source = %q, want %s in this file", line.Function, line.Source, name)
			}
		})
	}
}

// TestLog_FromADeferredFunctionOfTheCaller: the place is that of the panic, not
// of the function that recovered it.
func TestLog_FromADeferredFunctionOfTheCaller(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	var logged, returned error
	for _, recovered := range []func(any){
		func(r any) {
			logged = panicsafe.Log(t.Context(), slog.New(slog.NewTextHandler(&out, nil)), "work", r, "event", "x.y")
		},
		func(r any) { returned = panicsafe.Recovered(r) },
	} {
		func() {
			defer func() { recovered(recover()) }()
			_ = panicsByCall()
		}()
	}
	for name, text := range map[string]string{"line": out.String(), "error of Log": logged.Error(), "error of Recovered": returned.Error()} {
		if !strings.Contains(text, "panicsByCall") || !strings.Contains(text, "string") || strings.Contains(text, secret) {
			t.Errorf("%s = %q, want the type and the place without the value", name, text)
		}
	}
	if !strings.Contains(out.String(), "event=x.y") || !errors.Is(logged, panicsafe.ErrPanic) || !errors.Is(returned, panicsafe.ErrPanic) {
		t.Errorf("line = %q, errors = %v, %v", out.String(), logged, returned)
	}
}

// brokenHandler panics in the one method named by in.
type brokenHandler struct {
	slog.Handler

	in string
}

func (h brokenHandler) fail(method string) {
	if h.in == method {
		panic(secret)
	}
}

func (h brokenHandler) Enabled(context.Context, slog.Level) bool {
	h.fail("Enabled")
	return true
}

func (h brokenHandler) Handle(ctx context.Context, r slog.Record) error {
	h.fail("Handle")
	return h.Handler.Handle(ctx, r)
}

func (h brokenHandler) WithAttrs(a []slog.Attr) slog.Handler {
	h.fail("WithAttrs")
	return brokenHandler{h.Handler.WithAttrs(a), h.in}
}

func (h brokenHandler) WithGroup(n string) slog.Handler {
	h.fail("WithGroup")
	return brokenHandler{h.Handler.WithGroup(n), h.in}
}

func TestLogger_SurvivesItsHandler(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"Enabled", "Handle", "WithAttrs", "WithGroup", "none"} {
		t.Run(in, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			broken := slog.New(brokenHandler{slog.NewTextHandler(&out, nil), in})
			panicsafe.Logger(broken).With("a", 1).WithGroup("g").Error("line", "b", 2)
			if written := strings.Contains(out.String(), "msg=line"); written != (in != "Enabled" && in != "Handle") {
				t.Errorf("line written = %v: %q", written, out.String())
			}
			if err := panicsafe.Do(t.Context(), broken, "work", func() error { panic(secret) }); !errors.Is(err, panicsafe.ErrPanic) {
				t.Errorf("err = %v, want ErrPanic", err)
			}
		})
	}
}

func TestNilLogger(t *testing.T) {
	t.Parallel()
	panicsafe.Logger(nil).Error("dropped")
	if err := panicsafe.Do(t.Context(), nil, "work", func() error { panic(secret) }); !errors.Is(err, panicsafe.ErrPanic) {
		t.Errorf("err = %v, want ErrPanic", err)
	}
}
