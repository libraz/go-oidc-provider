package interaction_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	authnpassword "github.com/libraz/go-oidc-provider/internal/authn/password"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// TestHTMLDriver_LockedUsername renders a password prompt locked by an
// id_token_hint. A known username is stated and submitted read-only; an
// unknown one leaves the field editable, or nobody could sign in.
func TestHTMLDriver_LockedUsername(t *testing.T) {
	t.Parallel()

	const (
		editable = `<input name="username" type="text" required>`
		locked   = `<input name="username" type="text" value="a&lt;b@example.com" readonly required>`
		password = `<input name="password" type="password" required>` //nolint:gosec // G101: markup, not a credential.
	)
	for name, tc := range map[string]struct {
		driver interaction.HTMLDriver
		locale string
		data   interaction.PasswordPromptData
		want   []string
		absent string
	}{
		"locked": {
			data:   interaction.PasswordPromptData{UsernameHint: "a<b@example.com", IDTokenHintSub: "sub-1", IDTokenHintLocked: true},
			want:   []string{"<p>You are signing in as a&lt;b@example.com.</p>", locked, password},
			absent: "Hint: ",
		},
		"locked, translated": {
			driver: interaction.HTMLDriver{Translator: seedTranslator(t)}, locale: "ja",
			data:   interaction.PasswordPromptData{UsernameHint: "a<b@example.com", IDTokenHintSub: "sub-1", IDTokenHintLocked: true},
			want:   []string{"<p>a&lt;b@example.com としてサインインします。</p>", locked},
			absent: "signing in as",
		},
		"locked, username unknown": {
			data:   interaction.PasswordPromptData{IDTokenHintSub: "sub-1", IDTokenHintLocked: true},
			want:   []string{editable, password},
			absent: "sub-1",
		},
		"not locked": {
			data:   interaction.PasswordPromptData{UsernameHint: "a<b@example.com"},
			want:   []string{"<p>Hint: a&lt;b@example.com</p>", editable},
			absent: "signing in as",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rec := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/interaction/u-1", http.NoBody)
			if err := tc.driver.Render(rec, req, interaction.Prompt{
				Type: authnpassword.PromptType, Data: tc.data, Locale: tc.locale, StateRef: "ref-1",
				Inputs: []interaction.FieldSpec{
					{Name: authnpassword.UsernameFieldName, Kind: interaction.FieldText, Label: "Username", Required: true},
					{Name: authnpassword.PasswordFieldName, Kind: interaction.FieldPassword, Label: "Password", Required: true},
				},
			}); err != nil {
				t.Fatalf("Render: %v", err)
			}
			body := rec.Body.String()
			for _, want := range tc.want {
				if !strings.Contains(body, want) {
					t.Errorf("page lacks %s\n%s", want, body)
				}
			}
			if strings.Contains(body, tc.absent) {
				t.Errorf("page carries %q\n%s", tc.absent, body)
			}
		})
	}
}
