//go:build example

// probe.go — self-verify probe for example 31-device-code-cli.
//
// Drives the full device-code round-trip over HTTP against an
// httptest-hosted OP, verification page included, and exits 1 before the
// public listener binds if any step regresses.

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/libraz/go-oidc-provider/examples/internal/serve"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/devicecodekit"
)

// selfVerify requests a code, checks that the page refuses every approval
// that misses one of its obligations, then approves and redeems the code.
func selfVerify(logger *slog.Logger) (err error) {
	handler, provider, st, err := buildServer(logger)
	if err != nil {
		return err
	}
	srv := httptest.NewServer(handler)
	defer func() {
		srv.Close()
		err = errors.Join(err, serve.Shutdown(srv.Config, provider))
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	authz, err := postDeviceAuthorization(ctx, srv.URL+deviceAuthPath)
	if err != nil {
		return fmt.Errorf("device_authorization: %w", err)
	}
	if authz.DeviceCode == "" || authz.UserCode == "" {
		return errors.New("device_authorization response missing device_code or user_code")
	}

	if err := refusedApprovals(ctx, srv.URL, authz.UserCode); err != nil {
		return err
	}
	deps := &devicecodekit.Deps{DeviceCodes: st.DeviceCodes()}
	if _, err := devicecodekit.PendingRequest(ctx, deps, authz.UserCode); err != nil {
		return fmt.Errorf("a refused approval decided the device code: %w", err)
	}

	b, err := newBrowser(srv.URL)
	if err != nil {
		return err
	}
	if err := b.signIn(ctx, authz.UserCode, demoOTP); err != nil {
		return fmt.Errorf("sign in: %w", err)
	}
	// Typed the way a person would, in lower case with a dash.
	typed := strings.ToLower(authz.UserCode[:4] + "-" + authz.UserCode[4:])
	if err := b.submitCode(ctx, typed); err != nil {
		return fmt.Errorf("submit user_code: %w", err)
	}
	// Only the token is missing here, so nothing else can be what refuses it.
	if err := b.expect(ctx, http.StatusForbidden, verifyDecisionPath, url.Values{"decision": {"allow"}}); err != nil {
		return fmt.Errorf("approval without a CSRF token: %w", err)
	}
	if err := b.expect(ctx, http.StatusOK, verifyDecisionPath, b.decision("allow")); err != nil {
		return fmt.Errorf("approve: %w", err)
	}

	return redeemOnce(ctx, srv.URL+tokenPath, authz.DeviceCode)
}

// redeemOnce exchanges the approved code and requires the id_token to report
// the page's two-factor login.
func redeemOnce(ctx context.Context, endpoint, deviceCode string) error {
	tok, err := postTokenOnce(ctx, endpoint, deviceCode)
	if err != nil {
		return fmt.Errorf("token: %w", err)
	}
	if tok.AccessToken == "" {
		return errors.New("token response missing access_token")
	}
	claims, err := decodeIDTokenClaims(tok.IDToken)
	if err != nil {
		return err
	}
	if claims.ACR != op.AAL2.ACRURI() || !slices.Contains(claims.AMR, "otp") {
		return fmt.Errorf("id_token acr=%q amr=%v does not report the page's two-factor login", claims.ACR, claims.AMR)
	}
	return nil
}

// refusedApprovals sends the approvals the page must not honour.
func refusedApprovals(ctx context.Context, base, userCode string) error {
	b, err := newBrowser(base)
	if err != nil {
		return err
	}
	if err := b.expect(ctx, http.StatusUnauthorized, verifyDecisionPath, b.decision("allow")); err != nil {
		return fmt.Errorf("approval without a session: %w", err)
	}
	if err := b.signIn(ctx, userCode, ""); err != nil {
		return fmt.Errorf("sign in without a second factor: %w", err)
	}
	if err := b.expect(ctx, http.StatusConflict, verifyDecisionPath, b.decision("allow")); err != nil {
		return fmt.Errorf("approval before the code was entered: %w", err)
	}
	if err := b.submitCode(ctx, userCode); err != nil {
		return fmt.Errorf("submit user_code: %w", err)
	}
	if err := b.expect(ctx, http.StatusForbidden, verifyDecisionPath, b.decision("allow")); err != nil {
		return fmt.Errorf("approval without a second factor: %w", err)
	}
	b.origin = "https://attacker.example"
	if err := b.expect(ctx, http.StatusForbidden, verifyLoginPath, url.Values{}); err != nil {
		return fmt.Errorf("cross-origin sign-in: %w", err)
	}
	return nil
}
