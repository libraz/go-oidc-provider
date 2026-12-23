//go:build example

// verification.go — the verification page for example
// 31-device-code-cli, mounted by the embedder at the verification_uri
// the OP advertises.
//
// Approving a user_code issues tokens, so the page meets what
// [devicecodekit.ApproveUserCode] asks of its caller:
//
//   - approval is a POST carrying a CSRF token bound to the session, and
//     cross-origin POSTs are refused before any handler runs;
//   - subject, auth_time, acr and amr come from that session, never from
//     the form;
//   - the client and scopes shown come from the stored record;
//   - scopes that outlive the visit need a second factor first.

package main

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/devicecodekit"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
)

const (
	verifyPath         = "/device"
	verifyLoginPath    = "/device/login"
	verifyCodePath     = "/device/code"
	verifyDecisionPath = "/device/decision"

	// pageSessionCookie names the page's own login session. Serve it as a
	// Secure __Host- cookie in production; this demo listens on plain HTTP.
	pageSessionCookie = "device_page_session"

	// pageSessionTTL bounds how old an approving user's login may be.
	pageSessionTTL = 15 * time.Minute

	// Stand-ins for the application's real credential checks.
	demoPassword = "demo-password"
	demoOTP      = "492817"

	maxFormBytes = 4 << 10
)

// pageSession is the server-side state of one signed-in browser.
type pageSession struct {
	subject  string
	authTime time.Time
	mfa      bool
	csrf     string
	// attemptKey is what user_code guesses are charged to.
	attemptKey string
	// userCode is the code this session verified; only it can be decided.
	userCode string
}

// authContext is what the issued tokens may say about this login.
func (s pageSession) authContext() devicecodekit.AuthContext {
	auth := devicecodekit.AuthContext{ACR: op.AAL1.ACRURI(), AMR: []string{"pwd"}, AuthTime: s.authTime}
	if s.mfa {
		auth.ACR, auth.AMR = op.AAL2.ACRURI(), []string{"pwd", "otp", "mfa"}
	}
	return auth
}

type verificationPage struct {
	deps *devicecodekit.Deps

	mu       sync.Mutex
	sessions map[string]pageSession
}

// newVerificationPage returns the page's handler. AuditLogger is what makes
// the ceremony observable: the helpers write their approve / deny /
// brute-force events onto it as audit="true" records.
func newVerificationPage(codes store.DeviceCodeStore, logger *slog.Logger) http.Handler {
	p := &verificationPage{
		deps:     &devicecodekit.Deps{DeviceCodes: codes, AuditLogger: logger},
		sessions: map[string]pageSession{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+verifyPath, p.entry)
	mux.HandleFunc("POST "+verifyLoginPath, p.login)
	mux.HandleFunc("POST "+verifyCodePath, p.withSession(p.submitCode))
	mux.HandleFunc("POST "+verifyDecisionPath, p.withSession(p.decide))
	return http.NewCrossOriginProtection().Handler(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			// A framed page could trick the user into clicking Allow.
			w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'")
			w.Header().Set("Referrer-Policy", "no-referrer")
			r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
			mux.ServeHTTP(w, r)
		},
	))
}

// entry shows the login form, or the code form once signed in. A user_code
// in the URL (verification_uri_complete) only pre-fills the field.
func (p *verificationPage) entry(w http.ResponseWriter, r *http.Request) {
	view := pageView{UserCode: r.URL.Query().Get("user_code")}
	if _, sess, ok := p.session(r); ok {
		view.CSRF = sess.csrf
	}
	render(w, view)
}

func (p *verificationPage) login(w http.ResponseWriter, r *http.Request) {
	if !equal(r.PostFormValue("username"), "alice") || !equal(r.PostFormValue("password"), demoPassword) {
		http.Error(w, "wrong username or password", http.StatusUnauthorized)
		return
	}
	otp := r.PostFormValue("otp")
	if otp != "" && !equal(otp, demoOTP) {
		http.Error(w, "wrong one-time code", http.StatusUnauthorized)
		return
	}
	// A fresh identifier on every login, so a planted cookie is worthless.
	id := rand.Text()
	p.mu.Lock()
	p.sessions[id] = pageSession{
		subject:    demoSubject,
		authTime:   now(),
		mfa:        otp != "",
		csrf:       rand.Text(),
		attemptKey: rand.Text(),
	}
	p.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: pageSessionCookie, Value: id, Path: verifyPath,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(pageSessionTTL.Seconds()),
	})
	q := url.Values{}
	if code := r.PostFormValue("user_code"); code != "" {
		q.Set("user_code", code)
	}
	http.Redirect(w, r, (&url.URL{Path: verifyPath, RawQuery: q.Encode()}).String(), http.StatusSeeOther)
}

// submitCode checks the typed code and asks for the decision, showing the
// client and scopes the record holds.
func (p *verificationPage) submitCode(w http.ResponseWriter, r *http.Request, id string, sess pageSession) {
	code := r.PostFormValue("user_code")
	matched, err := devicecodekit.VerifyUserCodeByAttemptKey(r.Context(), p.deps, sess.attemptKey, code)
	if err != nil || !matched {
		writeKitError(w, err)
		return
	}
	rec, err := devicecodekit.PendingRequest(r.Context(), p.deps, code)
	if err != nil {
		writeKitError(w, err)
		return
	}
	sess.userCode = rec.UserCode
	p.save(id, sess)
	render(w, pageView{CSRF: sess.csrf, UserCode: rec.UserCode, ClientID: rec.ClientID, Scopes: rec.Scope})
}

// decide approves or denies the code this session verified.
func (p *verificationPage) decide(w http.ResponseWriter, r *http.Request, id string, sess pageSession) {
	if sess.userCode == "" {
		http.Error(w, "enter the code first", http.StatusConflict)
		return
	}
	var err error
	switch r.PostFormValue("decision") {
	case "allow":
		var rec *store.DeviceCode
		if rec, err = devicecodekit.PendingRequest(r.Context(), p.deps, sess.userCode); err != nil {
			break
		}
		// The device grant enforces no acr, so the page's own policy is
		// the only step-up there is.
		if slices.Contains(rec.Scope, "offline_access") && !sess.mfa {
			http.Error(w, "sign in again with your one-time code to allow long-lived access", http.StatusForbidden)
			return
		}
		err = devicecodekit.ApproveUserCodeWithAuthContext(r.Context(), p.deps, sess.userCode, sess.subject, sess.authContext())
	case "deny":
		err = devicecodekit.DenyUserCode(r.Context(), p.deps, sess.userCode, devicecodekit.DenyReasonUserDenied)
	default:
		http.Error(w, "unknown decision", http.StatusBadRequest)
		return
	}
	if err != nil {
		writeKitError(w, err)
		return
	}
	sess.userCode = ""
	p.save(id, sess)
	render(w, pageView{Done: true})
}

// withSession admits a POST only from a signed-in browser that echoes the
// CSRF token of its own session.
func (p *verificationPage) withSession(next func(http.ResponseWriter, *http.Request, string, pageSession)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, sess, ok := p.session(r)
		if !ok {
			http.Error(w, "sign in first", http.StatusUnauthorized)
			return
		}
		if !equal(r.PostFormValue("csrf"), sess.csrf) {
			http.Error(w, "invalid CSRF token", http.StatusForbidden)
			return
		}
		next(w, r, id, sess)
	}
}

func (p *verificationPage) session(r *http.Request) (string, pageSession, bool) {
	c, err := r.Cookie(pageSessionCookie)
	if err != nil {
		return "", pageSession{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	sess, ok := p.sessions[c.Value]
	if ok && now().Sub(sess.authTime) > pageSessionTTL {
		delete(p.sessions, c.Value)
		ok = false
	}
	return c.Value, sess, ok
}

func (p *verificationPage) save(id string, sess pageSession) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sessions[id] = sess
}

// writeKitError answers unknown, mistyped and decided codes alike.
func writeKitError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, devicecodekit.ErrAttemptLocked):
		http.Error(w, "too many attempts, sign in again later", http.StatusTooManyRequests)
	case err == nil, errors.Is(err, devicecodekit.ErrUnknownDeviceCode),
		errors.Is(err, devicecodekit.ErrAlreadyDecided):
		http.Error(w, "code not recognised", http.StatusBadRequest)
	default:
		http.Error(w, "try again later", http.StatusInternalServerError)
	}
}

func equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func now() time.Time {
	return time.Now().UTC() //nolint:forbidigo // demo only: use your application's clock seam.
}

// pageView selects the form: login without CSRF, the code form with it, the
// decision once ClientID is set, and the closing message when Done.
type pageView struct {
	CSRF     string
	UserCode string
	ClientID string
	Scopes   []string
	Done     bool
}

func render(w http.ResponseWriter, view pageView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = pageTemplate.Execute(w, view)
}

// The client registered its ID and the URL may carry any user_code, so both are
// shown through [interaction.DisplayText]. The hidden field keeps the original.
var pageTemplate = template.Must(template.New("page").Funcs(template.FuncMap{
	"display": interaction.DisplayText,
}).Parse(`<!doctype html>
<html lang="en"><title>Connect a device</title><h1>Connect a device</h1>
{{- if .Done}}
<p>Done. You can return to your device.</p>
{{- else if .ClientID}}
<p><b>{{display .ClientID}}</b> asks for:</p>
<ul>{{range .Scopes}}<li>{{.}}</li>{{end}}</ul>
<p>Continue only if your device shows <b>{{display .UserCode}}</b>.</p>
<form method="post" action="/device/decision">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button name="decision" value="allow">Allow</button>
<button name="decision" value="deny">Deny</button>
</form>
{{- else if .CSRF}}
<form method="post" action="/device/code">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Code <input name="user_code" value="{{display .UserCode}}" autocomplete="off" required></label>
<button>Continue</button>
</form>
{{- else}}
<form method="post" action="/device/login">
<input type="hidden" name="user_code" value="{{.UserCode}}">
<label>Username <input name="username" autocomplete="username" required></label>
<label>Password <input name="password" type="password" autocomplete="current-password" required></label>
<label>One-time code <input name="otp" autocomplete="one-time-code" inputmode="numeric"></label>
<button>Sign in</button>
</form>
{{- end}}
</html>
`))
