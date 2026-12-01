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
