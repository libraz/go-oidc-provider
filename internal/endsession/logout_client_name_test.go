package endsession_test

import (
	"context"
	"html/template"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/endsession"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestLogoutTemplate_ClientNameCannotReorderThePage pins that the template
// gets the client's name with its direction controls made visible.
func TestLogoutTemplate_ClientNameCannotReorderThePage(t *testing.T) {
	t.Parallel()

	base := newHarness(t)
	if err := base.store.RegisterClient(context.Background(), &store.Client{
		ID: "named", ClientName: "ACME\u202Eknab\u200E",
	}); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	h := mountVariant(base, func(d *endsession.Deps) {
		d.ConfirmTemplate = template.Must(template.New("confirm").Parse(`[{{.ClientName}}]`))
	})
	sessionCookie, _ := h.issueSession(t)
	resp := h.doGET(t, url.Values{"client_id": {"named"}}, sessionCookie)
	defer resp.Body.Close()
	if body := readBody(t, resp); !strings.Contains(body, "[ACME\uFFFDknab\u200E]") {
		t.Errorf("page = %+q", body)
	}
}
