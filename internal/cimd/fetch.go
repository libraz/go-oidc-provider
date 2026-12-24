package cimd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/netsec"
	"github.com/libraz/go-oidc-provider/internal/securefetch"
)

// Fetch and cache envelope. The values are fixed rather than exposed as
// options: the body cap is the draft's recommended 5 KB, and the lifetime
// bounds keep a document from either hammering its host or outliving a
// change to it by more than a day.
const (
	maxDocumentBytes = 5 * 1024
	minDocumentTTL   = 60 * time.Second
	maxDocumentTTL   = 24 * time.Hour
	cacheMaxEntries  = 256
)

// acceptContentTypes is the media-type allow-list for a metadata document; the
// request's Accept header is derived from it.
//
//nolint:gochecknoglobals // closed allow-list, intentional package state.
var acceptContentTypes = []string{"application/json", "application/*+json"}

// Closed set of cimd.fetch_failed reasons.
const (
	reasonStatus      = "status"
	reasonNetwork     = "network"
	reasonTooLarge    = "too_large"
	reasonContentType = "content_type"
	reasonJSON        = "json"
	reasonValidation  = "validation"
)

// fallbackValidationCode is the error_code recorded when the validator's error
// does not carry a code of its own.
const fallbackValidationCode = "invalid_client_metadata"

// fetchFailure is the loader error for a document that could not be used. It
// carries only the closed reason and not the cause: the caller reports every
// failure as an unknown client, and remotecache negative-caches it.
type fetchFailure struct {
	reason string
}

func (f *fetchFailure) Error() string { return "cimd: metadata document " + f.reason }

// codedError is the shape a validator error exposes its wire error code with.
type codedError interface {
	ErrorCode() string
}

// validationCode extracts the validator's error code for the audit record.
func validationCode(err error) string {
	var coded codedError
	if errors.As(err, &coded) {
		if code := coded.ErrorCode(); code != "" {
			return code
		}
	}
	return fallbackValidationCode
}

// fetchPolicy returns the securefetch envelope for client_id URLs. The dev
// opt-in widens the scheme set to http and lifts the private and loopback
// deny-list together; cloud-metadata addresses stay refused either way.
func fetchPolicy(allowPrivate bool, optIn string, timeout time.Duration, lookup func(context.Context, string) ([]net.IPAddr, error)) securefetch.Policy {
	return securefetch.Policy{
		AllowPrivateNetwork:  allowPrivate,
		AllowLoopbackNetwork: allowPrivate,
		OptIn:                optIn,
		AllowedSchemes:       securefetch.Schemes(allowPrivate),
		MaxBodyBytes:         maxDocumentBytes,
		AcceptContentTypes:   acceptContentTypes,
		Timeout:              timeout,
		LookupHook:           lookup,
		// MaxRedirects stays zero: a 3xx is returned as-is and fails the
		// status check.
	}
}

// fetchDocument GETs the document at id and returns its body and headers, or a
// classified failure reason with its cause.
func fetchDocument(ctx context.Context, client *securefetch.Client, logger *slog.Logger, id string) ([]byte, http.Header, string, error) {
	req, err := client.NewRequest(ctx, http.MethodGet, id, nil)
	if err != nil {
		return nil, nil, reasonNetwork, namedRefusal(ctx, logger, id, err)
	}
	req.Header.Set("Accept", strings.Join(acceptContentTypes, ", "))
	body, resp, err := client.Do(req) //nolint:bodyclose // securefetch.Do drains and closes the body internally.
	if err != nil {
		return nil, nil, classifyFetchError(err), namedRefusal(ctx, logger, id, err)
	}
	// securefetch admits any 2xx; the draft requires exactly 200.
	if resp.StatusCode != http.StatusOK {
		return nil, nil, reasonStatus, fmt.Errorf("%w: %d", securefetch.ErrUnexpectedStatus, resp.StatusCode)
	}
	return body, resp.Header, "", nil
}

// namedRefusal logs err when the deny-list refused the fetch and marks it as
// named, so the event of the failure does not log it again.
func namedRefusal(ctx context.Context, logger *slog.Logger, id string, err error) error {
	if netsec.LogDenyListed(ctx, logger, "client_id_metadata", id, err) {
		return audit.Logged(err, audit.LevelWarn)
	}
	return err
}

// classifyFetchError maps a securefetch error onto the closed reason set.
// Anything that is not a response-side gate is a transport-level failure,
// including the URL- and dial-time SSRF refusals.
func classifyFetchError(err error) string {
	switch {
	case errors.Is(err, securefetch.ErrUnexpectedStatus):
		return reasonStatus
	case errors.Is(err, securefetch.ErrBodyTooLarge):
		return reasonTooLarge
	case errors.Is(err, securefetch.ErrUnexpectedContentType):
		return reasonContentType
	default:
		return reasonNetwork
	}
}

// documentTTL derives a document's cache lifetime from its response headers:
// Cache-Control max-age, else Expires, else the floor, clamped to
// [minDocumentTTL, maxDocumentTTL]. no-store, no-cache and private pin the
// floor. An unparseable Expires is treated as already expired (RFC 9111
// §5.3), which the clamp lifts to the floor.
func documentTTL(h http.Header, now time.Time) time.Duration {
	cc := securefetch.ParseCacheControl(h.Values("Cache-Control"))
	if cc.NoStore || cc.NoCache || cc.Private {
		return minDocumentTTL
	}
	ttl := minDocumentTTL
	switch {
	case cc.HasMaxAge:
		ttl = cc.MaxAge
	case h.Get("Expires") != "":
		if exp, err := http.ParseTime(h.Get("Expires")); err == nil {
			ttl = exp.Sub(now)
		} else {
			ttl = 0
		}
	}
	return min(max(ttl, minDocumentTTL), maxDocumentTTL)
}
