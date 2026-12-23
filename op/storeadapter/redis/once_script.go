package oidcredis

import (
	"context"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/libraz/go-oidc-provider/internal/keys"
)

// receiptTTL outlasts every retry of one call: the client sends a command
// again within seconds of losing its response.
const receiptTTL = time.Minute

// onceScript is a script whose success its own second attempt must not
// refuse. The client sends a script again when the connection fails before
// the reply, and a script that consumed, claimed or replaced something then
// finds its precondition gone.
//
// Each call therefore carries a random receipt key as its last KEYS entry.
// The script records it when it returns 1, and a call that finds its
// receipt answers 1 without running again.
type onceScript struct {
	parent *Store
	script *redis.Script
}

// newOnceScript wraps body, which returns 1 when it applied its change.
func newOnceScript(parent *Store, body string) *onceScript {
	return &onceScript{parent: parent, script: redis.NewScript(`
local receipt = KEYS[#KEYS]
if redis.call("EXISTS", receipt) == 1 then return 1 end
local function apply()
` + body + `
end
local code = apply()
if code == 1 then
	redis.call("SET", receipt, "1", "PX", ` + strconv.FormatInt(receiptTTL.Milliseconds(), 10) + `)
end
return code
`)}
}

func (o *onceScript) run(ctx context.Context, scriptKeys []string, args ...any) (int, error) {
	id, err := newCallID()
	if err != nil {
		return 0, err
	}
	scriptKeys = append(scriptKeys, o.parent.prefix+"receipt:"+id)
	return o.script.Run(ctx, o.parent.client, scriptKeys, args...).Int()
}

// newCallID returns a random value naming one call to the adapter.
func newCallID() (string, error) {
	id, err := keys.RandomUint63Except(0)
	if err != nil {
		return "", err
	}
	return strconv.FormatUint(id, 36), nil
}
