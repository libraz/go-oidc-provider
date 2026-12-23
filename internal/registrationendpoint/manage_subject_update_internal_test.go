package registrationendpoint

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestManage_Update_StoredPairwiseKeepsItsSubjects updates pairwise clients
// stored before their redirect URIs had to be https on one host. A single
// redirect host already gives the users their subjects, so no update may move
// them; several hosts give none, so there is nothing to keep.
func TestManage_Update_StoredPairwiseKeepsItsSubjects(t *testing.T) {
	t.Parallel()

	oneHost := []string{"http://[::1]/cb"}
	severalHosts := []string{"http://[::1]/cb", "https://rp.example.com/cb"}
	// The listener's 127.0.0.1 is another host than either list names.
	sectorServer := newTLSSectorServer(t, http.StatusOK, `["`+strings.Join(severalHosts, `","`)+`"]`)
	for name, tc := range map[string]struct {
		redirectURIs []string
		change       map[string]any
		want         int
	}{
		"one host, subject_type":               {oneHost, map[string]any{"subject_type": "public"}, http.StatusBadRequest},
		"one host, sector_identifier_uri":      {oneHost, map[string]any{"sector_identifier_uri": sectorServer.URL}, http.StatusBadRequest},
		"one host, client_name":                {oneHost, map[string]any{"client_name": "renamed"}, http.StatusOK},
		"several hosts, subject_type":          {severalHosts, map[string]any{"subject_type": "public"}, http.StatusOK},
		"several hosts, sector_identifier_uri": {severalHosts, map[string]any{"sector_identifier_uri": sectorServer.URL}, http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := inmem.New()
			server := httptest.NewServer(Handler(Deps{
				Issuer: "https://op.example.com", RegisterPath: "/register", Open: true, PairwiseEnabled: true,
				Clients: st, InitialAccessTokens: st.InitialAccessTokens(), RegistrationAccessTokens: st.RegistrationAccessTokens(),
				SectorResolver: newSectorTestResolver(sectorServer),
			}))
			t.Cleanup(server.Close)
			metadata := map[string]any{
				"redirect_uris": []string{"https://rp.example.com/cb"}, "subject_type": "pairwise",
				"application_type": "native", "token_endpoint_auth_method": "none",
			}
			created := doMetadataRequest(t, server.Client(), http.MethodPost, server.URL+"/register", "", metadata, http.StatusCreated)
			client, err := st.GetClient(t.Context(), requiredString(t, created, "client_id"))
			if err != nil {
				t.Fatal(err)
			}
			client.RedirectURIs = tc.redirectURIs
			if err := st.UpdateClient(t.Context(), client); err != nil {
				t.Fatal(err)
			}

			metadata["client_id"] = client.ID
			metadata["redirect_uris"] = tc.redirectURIs
			for member, value := range tc.change {
				metadata[member] = value
			}
			body := doMetadataRequest(t, server.Client(), http.MethodPut, server.URL+"/register/"+client.ID,
				requiredString(t, created, "registration_access_token"), metadata, tc.want)
			if tc.want == http.StatusBadRequest && body["error"] != "invalid_client_metadata" {
				t.Errorf("error = %v, want invalid_client_metadata", body["error"])
			}
			after, err := st.GetClient(t.Context(), client.ID)
			if err != nil {
				t.Fatal(err)
			}
			if refused := tc.want == http.StatusBadRequest; refused &&
				(after.SubjectType != client.SubjectType || after.SectorIdentifierURI != client.SectorIdentifierURI) {
				t.Errorf("a refused update was stored: %+v", after)
			}
		})
	}
}
