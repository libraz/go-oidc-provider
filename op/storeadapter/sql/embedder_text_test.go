package oidcsql_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

func TestSQLite_EmbedderText(t *testing.T) {
	t.Parallel()
	runEmbedderText(t, newSQLiteFactory(t))
}

// embedderTextWrites puts a text the embedder chose into each record that holds
// one, under a fresh id, and reads it back.
func embedderTextWrites(s *oidcsql.Store, now time.Time) map[string]func(ctx context.Context, id, text string) (any, error) {
	refresh := func(ctx context.Context, rec *store.RefreshToken) (*store.RefreshToken, error) {
		rec.ClientID, rec.Subject, rec.GrantID, rec.Scope = "client", "sub", "grant", []string{"openid"}
		rec.CreatedAt, rec.ExpiresAt = now, now.Add(time.Hour)
		id := rec.ID
		if err := s.RefreshTokens().Save(ctx, rec); err != nil {
			return nil, err
		}
		return s.RefreshTokens().Find(ctx, id)
	}
	session := func(ctx context.Context, rec *store.Session) (*store.Session, error) {
		rec.Subject, rec.ChooserGroupID, rec.AuthTime = "sub", "group", now
		rec.CreatedAt, rec.UpdatedAt, rec.ExpiresAt = now, now, now.Add(time.Hour)
		id := rec.ID
		if err := s.Sessions().Save(ctx, rec); err != nil {
			return nil, err
		}
		return s.Sessions().Find(ctx, id)
	}
	return map[string]func(ctx context.Context, id, text string) (any, error){
		"client name": func(ctx context.Context, id, text string) (any, error) {
			if err := s.RegisterClient(ctx, &store.Client{ID: id, ClientName: text}); err != nil {
				return nil, err
			}
			got, err := s.Clients().GetClient(ctx, id)
			if err != nil {
				return nil, err
			}
			return got.ClientName, nil
		},
		"user claim": func(ctx context.Context, id, text string) (any, error) {
			if err := s.PutUser(ctx, &store.User{Subject: id, Claims: map[string]any{"name": text}, UpdatedAt: now}); err != nil {
				return nil, err
			}
			got, err := s.Users().FindBySubject(ctx, id)
			if err != nil {
				return nil, err
			}
			return got.Claims["name"], nil
		},
		"refresh token issued subject": func(ctx context.Context, id, text string) (any, error) {
			got, err := refresh(ctx, &store.RefreshToken{ID: id, IssuedSubject: text})
			if err != nil {
				return nil, err
			}
			return got.IssuedSubject, nil
		},
		"refresh token acr": func(ctx context.Context, id, text string) (any, error) {
			got, err := refresh(ctx, &store.RefreshToken{ID: id, ACR: text})
			if err != nil {
				return nil, err
			}
			return got.ACR, nil
		},
		"refresh token amr": func(ctx context.Context, id, text string) (any, error) {
			got, err := refresh(ctx, &store.RefreshToken{ID: id, AMR: []string{text}})
			if err != nil {
				return nil, err
			}
			return strings.Join(got.AMR, "|"), nil
		},
		"session acr": func(ctx context.Context, id, text string) (any, error) {
			got, err := session(ctx, &store.Session{ID: id, ACR: text})
			if err != nil {
				return nil, err
			}
			return got.ACR, nil
		},
		"session amr": func(ctx context.Context, id, text string) (any, error) {
			got, err := session(ctx, &store.Session{ID: id, AMR: []string{text}})
			if err != nil {
				return nil, err
			}
			return strings.Join(got.AMR, "|"), nil
		},
		"security event": func(ctx context.Context, id, text string) (any, error) {
			// The queue holds JSON the OP encoded, so the text comes back as
			// JSON spells it.
			claims, err := json.Marshal(map[string]any{"jti": id, "reason": text})
			if err != nil {
				return nil, err
			}
			stream := "stream-" + id
			if err := s.SSFStreams().Create(ctx, &store.SSFStream{
				ID: stream, ClientID: "client-" + id, Status: store.SSFStreamEnabled, CreatedAt: now, UpdatedAt: now,
				Delivery: store.SSFDelivery{Method: store.SSFDeliveryPoll},
			}); err != nil {
				return nil, err
			}
			if err := s.SSFEvents().Enqueue(ctx, &store.SSFEvent{
				JTI: id, StreamID: stream, Kind: store.SSFEventKindEvent, Delivery: store.SSFDeliveryPoll,
				Claims: claims, NextAttemptAt: now, ExpiresAt: now.Add(time.Hour),
			}); err != nil {
				return nil, err
			}
			events, _, err := s.SSFEvents().Pending(ctx, stream, 10)
			if err != nil || len(events) != 1 {
				return len(events), err
			}
			if string(events[0].Claims) == string(claims) {
				return text, nil
			}
			return string(events[0].Claims), nil
		},
	}
}

// runEmbedderText writes texts an embedder may hand over. A store returns each
// unchanged or, where no column of the engine can hold it, refuses it, and the
// next record of the same kind is written as usual. In a JSON column a byte
// that is not UTF-8 becomes U+FFFD, as in the JSON the OP answers with.
func runEmbedderText(t *testing.T, f contract.Factory) {
	b := f(t)
	s, ok := b.Store.(*oidcsql.Store)
	if !ok {
		t.Fatal("the factory did not produce an *oidcsql.Store")
	}
	inJSON := map[string]bool{"user claim": true, "refresh token amr": true, "session amr": true}
	texts := []struct {
		name, value string
		refusable   bool
	}{
		{"not UTF-8", "a\xffb", true},
		{"NUL", "a\x00b", true},
		{"control characters", "a\x01\x1bb", false},
		{"direction control", "a\u202eb", false},
		{"outside the BMP", "a\U0001F600b", false},
		{"markup", `"><script>x</script>`, false},
		{"256 characters", strings.Repeat("l", 256), true},
		{"70000 characters", strings.Repeat("l", 70_000), true},
	}
	for field, write := range embedderTextWrites(s, b.Now()) {
		for i, text := range texts {
			want, refusable := text.value, text.refusable
			if inJSON[field] && !utf8.ValidString(want) {
				want, refusable = strings.ToValidUTF8(want, "\uFFFD"), false
			}
			id := strings.ReplaceAll(field, " ", "-") + "-" + string(rune('a'+i))
			got, err := write(t.Context(), id, text.value)
			switch {
			case err != nil && refusable:
				t.Logf("%s, %s: refused: %.200v", field, text.name, err)
			case err != nil:
				t.Errorf("%s, %s: %.200v", field, text.name, err)
			case got != any(want):
				t.Errorf("%s, %s: read back %.200q, want %.200q", field, text.name, got, want)
			default:
				t.Logf("%s, %s: kept", field, text.name)
			}
			if got, err := write(t.Context(), id+"-next", "plain"); err != nil || got != any("plain") {
				t.Errorf("%s: the record after %s: %v, %v", field, text.name, got, err)
			}
		}
	}
}
