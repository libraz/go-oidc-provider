package authorizeendpoint

import (
	"net/http"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/op/store"
)

// redirectStepName is the persisted [store.Interaction.Step] while a
// redirect step waits for its callback. It is the CSRF scope of the
// record, so no prompt token stays valid across the external hop.
const redirectStepName = "auth.redirect"

// dispatchOutbound sends the browser to the external URL a redirect step
// produced. The chain state, which holds the pending callback binding, is
// persisted first; a save that does not land answers without a Location,
// so the browser never leaves for a callback the OP cannot recognise.
//
// The 303 carries no-referrer so the interaction URL does not reach the
// upstream, and no-store so the hop is never replayed from a cache. The
// URL was validated by the orchestrator before it was put on next.
func dispatchOutbound(
	w http.ResponseWriter,
	r *http.Request,
	deps resolved,
	rec *store.Interaction,
	state authorize.RequestState,
	next authn.State,
	now time.Time,
) {
	savedRec, savedState, err := persistAuthnState(r.Context(), deps, rec, state, next, redirectStepName, now)
	if err != nil {
		renderPersistFailure(w, r, deps, savedRec, savedState, rec.ClientID, err)
		return
	}
	httpx.StampNoStore(w)
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, next.Outbound, http.StatusSeeOther)
}
