package registrationendpoint_test

import (
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
)

// TestRegister_SignedResponseAlgNamesTheShapeTheOPServes drives every
// *_signed_response_alg member through the registration endpoint and
// pins the single rule they share: the member may name the shape its
// surface actually puts on the wire for this client, and nothing else.
// A 201 therefore means the client's later responses carry the named
// shape, and a value the OP would ignore is refused at registration
// time instead of surfacing as an algorithm mismatch on the RP's first
// verification attempt.
func TestRegister_SignedResponseAlgNamesTheShapeTheOPServes(t *testing.T) {
	t.Parallel()

	// encryptedUserInfoMetadata is the standard metadata set, which
	// registers UserInfo response encryption; every /userinfo response
	// for such a client is signed before it is encrypted.
	encryptedUserInfoMetadata := func(alg any) map[string]any {
		body := fullStandardMetadata()
		body["userinfo_signed_response_alg"] = alg
		return body
	}
	withMember := func(member string, value any) map[string]any {
		body := minimalMetadata()
		body[member] = value
		return body
	}

	cases := []struct {
		name string
		body map[string]any
		want int
	}{
		{
			name: "JARM response signed with an algorithm the OP does not hold",
			body: withMember("authorization_signed_response_alg", "RS256"),
			want: http.StatusBadRequest,
		},
		{
			name: "JARM response the client asks the OP to leave unsigned",
			body: withMember("authorization_signed_response_alg", "none"),
			want: http.StatusBadRequest,
		},
		{
			name: "JARM response signed with the algorithm the OP holds",
			body: withMember("authorization_signed_response_alg", "ES256"),
			want: http.StatusCreated,
		},
		{
			name: "UserInfo response signed with the algorithm the OP holds",
			body: withMember("userinfo_signed_response_alg", "ES256"),
			want: http.StatusCreated,
		},
		{
			name: "UserInfo response signed with an algorithm the OP does not hold",
			body: withMember("userinfo_signed_response_alg", "RS256"),
			want: http.StatusBadRequest,
		},
		{
			name: "unsigned UserInfo response, which is the default shape",
			body: withMember("userinfo_signed_response_alg", "none"),
			want: http.StatusCreated,
		},
		{
			name: "signed UserInfo response for a client whose responses are encrypted",
			body: encryptedUserInfoMetadata("ES256"),
			want: http.StatusCreated,
		},
		{
			name: "unsigned UserInfo response for a client whose responses are encrypted",
			body: encryptedUserInfoMetadata("none"),
			want: http.StatusBadRequest,
		},
		{
			name: "ID Token the client asks the OP to leave unsigned",
			body: withMember("id_token_signed_response_alg", "none"),
			want: http.StatusBadRequest,
		},
		{
			name: "introspection response the client asks the OP to leave unsigned",
			body: withMember("introspection_signed_response_alg", "none"),
			want: http.StatusCreated,
		},
		{
			name: "introspection response signed with the algorithm the OP holds",
			body: withMember("introspection_signed_response_alg", "ES256"),
			want: http.StatusCreated,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t, op.DynamicRegistration{})
			_, iat := f.issueIAT(t, op.InitialAccessTokenSpec{})

			resp := f.post(t, tc.body, iat)
			defer resp.Body.Close()

			if resp.StatusCode != tc.want {
				raw, _ := io.ReadAll(resp.Body)
				t.Fatalf("status=%d want %d body=%s", resp.StatusCode, tc.want, raw)
			}
			if tc.want != http.StatusBadRequest {
				return
			}
			if got := decodeBody(t, resp); got["error"] != "invalid_client_metadata" {
				t.Errorf("error=%v want invalid_client_metadata", got["error"])
			}
		})
	}
}

// TestManage_Update_RefusesJARMSigningAlgTheOPWillNotUse pins that the
// RFC 7592 update path holds the JARM member to the same rule as
// registration. The two paths share a validator, and a member that is
// refused on the way in must not be a way to smuggle the same
// expectation in afterwards.
func TestManage_Update_RefusesJARMSigningAlgTheOPWillNotUse(t *testing.T) {
	t.Parallel()

	f := newFixture(t, op.DynamicRegistration{})
	created := f.register(t, nil)

	body := minimalMetadata()
	body["authorization_signed_response_alg"] = "RS256"
	resp := f.manage(t, http.MethodPut, created.registrationClientURI, created.registrationAccessToken, body)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 400 body=%s", resp.StatusCode, raw)
	}
	if got := decodeBody(t, resp); got["error"] != "invalid_client_metadata" {
		t.Errorf("error=%v want invalid_client_metadata", got["error"])
	}
}

// TestManage_Update_UserInfoSignedResponseAlg follows the member through
// the stored record: registered, set again by an update, and cleared by one
// that omits it or names the unsigned default.
func TestManage_Update_UserInfoSignedResponseAlg(t *testing.T) {
	t.Parallel()

	f := newFixture(t, op.DynamicRegistration{})
	initial := minimalMetadata()
	initial["userinfo_signed_response_alg"] = "ES256"
	created := f.register(t, initial)
	rat := created.registrationAccessToken
	stored := func() string {
		t.Helper()
		client, err := f.prov.Store.GetClient(context.Background(), created.clientID)
		if err != nil {
			t.Fatalf("GetClient: %v", err)
		}
		return client.UserInfoSignedResponseAlg
	}
	if got := stored(); got != "ES256" {
		t.Errorf("stored after registration = %q, want ES256", got)
	}
	for _, step := range []struct {
		name string
		alg  any
		want string
	}{
		{"none", "none", ""},
		{"set", "ES256", "ES256"},
		{"omitted", nil, ""},
	} {
		body := minimalMetadata()
		if step.alg != nil {
			body["userinfo_signed_response_alg"] = step.alg
		}
		resp := f.manage(t, http.MethodPut, created.registrationClientURI, rat, body)
		got := decodeBody(t, resp)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status=%d body=%v", step.name, resp.StatusCode, got)
		}
		rat, _ = got["registration_access_token"].(string)
		if echoed, _ := got["userinfo_signed_response_alg"].(string); echoed != step.want {
			t.Errorf("%s: response names %q, want %q", step.name, echoed, step.want)
		}
		if alg := stored(); alg != step.want {
			t.Errorf("%s: stored %q, want %q", step.name, alg, step.want)
		}
	}
}
