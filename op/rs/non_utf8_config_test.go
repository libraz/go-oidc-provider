package rs_test

import (
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/rs"
)

// A token claim is JSON and so always UTF-8: no "iss" or "aud" could match.
func TestNew_RefusesIdentifierThatIsNotUTF8(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for field, set := range map[string]func(*rs.Config, string){
		"Config.Issuer":   func(c *rs.Config, suffix string) { c.Issuer += suffix },
		"Config.Audience": func(c *rs.Config, suffix string) { c.Audience += suffix },
	} {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			cfg := f.config()
			set(&cfg, "/a\xffb")
			if _, err := rs.New(cfg); err == nil || !strings.Contains(err.Error(), field+" is not valid UTF-8") {
				t.Errorf("err = %v, want %s refused as not UTF-8", err, field)
			}
			cfg = f.config()
			set(&cfg, "/日本")
			if _, err := rs.New(cfg); err != nil {
				t.Errorf("rs.New refused a %s in UTF-8: %v", field, err)
			}
		})
	}
}
