//go:build example

// device.go — the user's browser for example 31-device-code-cli.
//
// In production the user opens verification_uri on a phone or laptop.
// This file plays that browser over HTTP against the page in
// verification.go: open the page, sign in, submit the user_code, choose
// "Allow". It holds nothing but its cookie jar and the forms it was sent.

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// simulateBrowserApproval approves userCode after [demoApprovalDelay], so
// the polling loop observes at least one authorization_pending response.
func simulateBrowserApproval(ctx context.Context, base, userCode string) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(demoApprovalDelay):
	}
	b, err := newBrowser(base)
	if err != nil {
		return err
	}
	if err := b.signIn(ctx, userCode, demoOTP); err != nil {
		return err
	}
	if err := b.submitCode(ctx, userCode); err != nil {
		return err
	}
	if err := b.expect(ctx, http.StatusOK, verifyDecisionPath, b.decision("allow")); err != nil {
		return err
	}
	fmt.Printf("[browser] user approved user_code=%s subject=%s\n", userCode, demoSubject)
	return nil
}

// browser is a cookie jar plus the CSRF token of the last page it loaded.
type browser struct {
	client *http.Client
	base   string
	origin string
	csrf   string
}

func newBrowser(base string) (*browser, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	return &browser{client: &http.Client{Jar: jar}, base: base, origin: base}, nil
}

func (b *browser) signIn(ctx context.Context, userCode, otp string) error {
	return b.expect(ctx, http.StatusOK, verifyLoginPath, url.Values{
		"username": {"alice"}, "password": {demoPassword}, "otp": {otp}, "user_code": {userCode},
	})
}

func (b *browser) submitCode(ctx context.Context, userCode string) error {
	return b.expect(ctx, http.StatusOK, verifyCodePath, url.Values{"csrf": {b.csrf}, "user_code": {userCode}})
}

func (b *browser) decision(choice string) url.Values {
	return url.Values{"csrf": {b.csrf}, "decision": {choice}}
}

var csrfField = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// expect posts form and requires the page to answer with status want.
func (b *browser) expect(ctx context.Context, want int, path string, form url.Values) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.base+path, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", b.origin)
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != want {
		return fmt.Errorf("POST %s: status %d, want %d: %s", path, resp.StatusCode, want, strings.TrimSpace(string(body)))
	}
	if want != http.StatusOK || path == verifyDecisionPath {
		return nil
	}
	m := csrfField.FindSubmatch(body)
	if m == nil {
		return errors.New("page carries no CSRF token")
	}
	b.csrf = string(m[1])
	return nil
}
