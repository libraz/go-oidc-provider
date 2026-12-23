// Module github.com/libraz/go-oidc-provider/examples/internal/seedkit
// is a build-tag gated, demo-only helper that bundles a terminal QR
// renderer and an inmem.Store seeder used by examples/* main.go files
// that bootstrap a TOTP enrolment for the operator before serving.
//
// It is its own sub-module so the QR rendering dependency
// (rsc.io/qr) stays out of the host module's go.sum. Examples that
// import seedkit add their own replace directive pointing at this
// directory; see examples/20-mfa-totp / 23-step-up for the wiring.
module github.com/libraz/go-oidc-provider/examples/internal/seedkit

go 1.26.0

toolchain go1.27.5

require (
	github.com/libraz/go-oidc-provider v1.5.0
	rsc.io/qr v0.2.0
)

require (
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/fxamacker/cbor/v2 v2.10.0 // indirect
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
	github.com/go-viper/mapstructure/v2 v2.6.0 // indirect
	github.com/go-webauthn/webauthn v0.18.2 // indirect
	github.com/go-webauthn/x v0.4.1 // indirect
	github.com/golang-jwt/jwt/v5 v5.4.0 // indirect
	github.com/google/go-tpm v0.9.8 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/pandatix/go-abnf v0.5.5 // indirect
	github.com/philhofer/fwd v1.2.1 // indirect
	github.com/prometheus/client_golang v1.25.0 // indirect
	github.com/prometheus/client_model v0.6.3 // indirect
	github.com/prometheus/common v0.74.0 // indirect
	github.com/prometheus/procfs v0.23.0 // indirect
	github.com/tinylib/msgp v1.6.5 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

replace github.com/libraz/go-oidc-provider => ../../..
