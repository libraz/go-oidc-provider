package scenarios_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// embedderMark is in every text the hooks below return, so that a stored one
// is recognised.
const embedderMark = "embedder-text"

// unstorableTexts are texts one of the SQL engines refuses.
func unstorableTexts() map[string]string {
	return map[string]string{
		"not UTF-8": embedderMark + "\xff",
		"NUL":       embedderMark + "\x00",
		"too long":  embedderMark + strings.Repeat("l", 256),
	}
}

type fixedACRPolicy struct {
	acr string
	amr []string
}

func (p fixedACRPolicy) Resolve(context.Context, op.LoginContext, op.AAL) (acr string, amr []string, ok bool) {
	return p.acr, p.amr, true
}

func (fixedACRPolicy) Satisfies(context.Context, string, op.AAL, []op.StepKind) bool { return true }

// storedEmbedderTexts returns the marked texts in every record of s but the
// user directory, which only the embedder writes. It reads the in-memory store
// because that one refuses no text.
func storedEmbedderTexts(s *inmem.Store) []string {
	var found []string
	seen := map[uintptr]bool{}
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.String:
			if strings.Contains(v.String(), embedderMark) {
				found = append(found, v.String())
			}
		case reflect.Pointer, reflect.Map:
			if v.IsNil() || seen[v.Pointer()] {
				return
			}
			seen[v.Pointer()] = true
			if v.Kind() == reflect.Pointer {
				walk(v.Elem())
				return
			}
			for it := v.MapRange(); it.Next(); {
				walk(it.Key())
				walk(it.Value())
			}
		case reflect.Interface:
			if !v.IsNil() {
				walk(v.Elem())
			}
		case reflect.Struct:
			for i := range v.NumField() {
				if v.Type() == reflect.TypeFor[inmem.Store]() && v.Type().Field(i).Name == "users" {
					continue
				}
				walk(v.Field(i))
			}
		case reflect.Slice, reflect.Array:
			if v.Type().Elem().Kind() == reflect.Uint8 {
				if v.Kind() == reflect.Slice && strings.Contains(string(v.Bytes()), embedderMark) {
					found = append(found, string(v.Bytes()))
				}
				return
			}
			for i := range v.Len() {
				walk(v.Index(i))
			}
		default:
		}
	}
	walk(reflect.ValueOf(s))
	return found
}

// TestEmbedderText_ReachesNoStoreColumn returns texts that one engine refuses
// and another keeps from each hook of the embedder, and runs a sign-in, a
// redemption, a refresh and /userinfo. None reaches the store, so the outcome
// does not depend on the engine.
func TestEmbedderText_ReachesNoStoreColumn(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, redeemed int, claims map[string]any, opts ...op.Option) []string {
		t.Helper()
		f := newServerErrorFixture(t, append(opts, op.WithAccessTokenFormat(op.AccessTokenFormatOpaque))...)
		client := f.client.Clone()
		client.Scopes = []string{"openid", "offline_access", "profile", "address"}
		if err := f.tk.Store.UpdateClient(t.Context(), client); err != nil {
			t.Fatalf("UpdateClient: %v", err)
		}
		f.tk.Store.PutUser(t.Context(), &store.User{Subject: scenariokit.DefaultSubject, Claims: claims})
		flow := scenariokit.RunCodeFlow(t, f.tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
			ClientID: client.ID, RedirectURI: client.RedirectURIs[0], Scope: "openid offline_access profile address",
			PKCE: scenariokit.NewPKCEPair(""), Extra: url.Values{"claims": {`{"id_token":{"name":null,"address":null}}`}},
		})
		if redeemed != http.StatusOK {
			resp := f.post(t, "/token", f.codeForm(flow.Code), nil)
			defer resp.Body.Close()
			if resp.StatusCode != redeemed {
				t.Fatalf("/token status = %d, want %d", resp.StatusCode, redeemed)
			}
			return storedEmbedderTexts(f.tk.Store)
		}
		tokens := f.token(t, f.codeForm(flow.Code))
		if tokens.RefreshToken == "" {
			t.Fatal("no refresh token was issued")
		}
		rotated := f.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}})
		resp := f.get(t, "/userinfo", "Bearer "+rotated.AccessToken)
		defer resp.Body.Close()
		if body, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusOK {
			t.Fatalf("/userinfo status = %d: %s", resp.StatusCode, body)
		}
		return storedEmbedderTexts(f.tk.Store)
	}

	for name, text := range unstorableTexts() {
		for hook, tc := range map[string]struct {
			opts     []op.Option
			claims   map[string]any
			redeemed int
		}{
			"acr of an ACR policy": {opts: []op.Option{op.WithACRPolicy(fixedACRPolicy{acr: text})}, redeemed: http.StatusOK},
			"amr of an ACR policy": {opts: []op.Option{op.WithACRPolicy(fixedACRPolicy{acr: "urn:x", amr: []string{text}})}, redeemed: http.StatusOK},
			"user claims": {claims: map[string]any{
				"name": text, "address": map[string]any{"formatted": text},
			}, redeemed: http.StatusOK},
			"generated sub": {opts: []op.Option{op.WithSubjectGenerator(suffixGenerator(text))}, redeemed: http.StatusInternalServerError},
		} {
			t.Run(hook+"/"+name, func(t *testing.T) {
				t.Parallel()
				for _, stored := range run(t, tc.redeemed, tc.claims, tc.opts...) {
					t.Errorf("stored %.80q", stored)
				}
			})
		}
	}

	// The scan does see what the OP stores.
	t.Run("usable text", func(t *testing.T) {
		t.Parallel()
		stored := run(t, http.StatusOK, nil, op.WithACRPolicy(fixedACRPolicy{acr: embedderMark + "-acr", amr: []string{embedderMark + "-amr"}}),
			op.WithSubjectGenerator(suffixGenerator(embedderMark+"-sub")))
		for _, want := range []string{"-acr", "-amr", "-sub"} {
			if !strings.Contains(strings.Join(stored, "\n"), embedderMark+want) {
				t.Errorf("the scan misses the text ending in %s: %q", want, stored)
			}
		}
		for _, text := range stored {
			if !utf8.ValidString(text) {
				t.Errorf("stored %q", text)
			}
		}
	})
}
