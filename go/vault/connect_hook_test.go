package vault

import (
	"context"
	"errors"
	"testing"

	"enclave-os-mini/clients/go/ratls"
)

// DialOptions.Connect replaces ratls.Connect: a container passes its
// manager's tunnel, so it never holds its identity key.
func TestDialUsesTheConnectHook(t *testing.T) {
	hookErr := errors.New("hook was used")
	var gotHost string
	var gotPort int
	_, err := Dial(context.Background(), VaultRegistration{Endpoint: "vault.example:8443"}, DialOptions{
		VaultPolicy: &ratls.VerificationPolicy{TEE: ratls.TeeTypeSGX},
		Connect: func(host string, port int, _ *ratls.Options) (*ratls.Client, error) {
			gotHost, gotPort = host, port
			return nil, hookErr
		},
	})
	if !errors.Is(err, hookErr) {
		t.Fatalf("Dial did not go through the hook: %v", err)
	}
	if gotHost != "vault.example" || gotPort != 8443 {
		t.Errorf("hook got %s:%d", gotHost, gotPort)
	}
}

// A vault's quote is always verified: Dial refuses without a VaultPolicy,
// before it connects.
func TestDialRefusesWithoutAPolicy(t *testing.T) {
	connected := false
	_, err := Dial(context.Background(), VaultRegistration{Endpoint: "vault.example:8443"}, DialOptions{
		Connect: func(string, int, *ratls.Options) (*ratls.Client, error) {
			connected = true
			return nil, errors.New("should not connect")
		},
	})
	if err == nil || connected {
		t.Fatalf("Dial without a VaultPolicy: err=%v connected=%v", err, connected)
	}
}

// DialOptions.KeyExchange reaches the connection's options; the zero value
// is the library's default, KeyExchangePrefer.
func TestDialPassesTheKeyExchange(t *testing.T) {
	for _, want := range []ratls.KeyExchange{ratls.KeyExchangePrefer, ratls.KeyExchangeRequireHybrid} {
		hookErr := errors.New("hook was used")
		var got ratls.KeyExchange = -1
		_, err := Dial(context.Background(), VaultRegistration{Endpoint: "vault.example:8443"}, DialOptions{
			VaultPolicy: &ratls.VerificationPolicy{TEE: ratls.TeeTypeSGX},
			KeyExchange: want,
			Connect: func(_ string, _ int, opts *ratls.Options) (*ratls.Client, error) {
				got = opts.KeyExchange
				return nil, hookErr
			},
		})
		if !errors.Is(err, hookErr) {
			t.Fatalf("Dial did not go through the hook: %v", err)
		}
		if got != want {
			t.Errorf("KeyExchange %v reached the dial as %v", want, got)
		}
	}
	var zero DialOptions
	if zero.KeyExchange != ratls.KeyExchangePrefer {
		t.Errorf("zero DialOptions.KeyExchange is %v, want KeyExchangePrefer", zero.KeyExchange)
	}
}
