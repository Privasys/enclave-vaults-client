// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

import (
	"encoding/json"
	"strings"
	"testing"
)

// The wire form the vault reads (enclave-os-vault credential_vectors.rs,
// a_policy_with_providers_and_credentials_keeps_its_stored_form).
func TestProviderPolicyWireForm(t *testing.T) {
	p := KeyPolicy{
		Version:    1,
		Principals: PrincipalSet{Owner: AtProvider(0, "person-1"), Managers: []Principal{AtProvider(1, "oid-1", "VaultSigner")}},
		Operations: []OperationRule{{Ops: []Operation{OpSign}, Principals: []PrincipalRef{RefManager(0)}}},
		Providers: []ProviderEntry{
			{Iss: "https://privasys.id", Aud: "privasys-platform-test", Binds: true},
			{Iss: "https://login.microsoftonline.com/t/v2.0", Aud: "client-1", SubjectClaim: "oid", RolesClaim: "roles"},
		},
	}
	if err := CheckProviders(p.Providers); err != nil {
		t.Fatal(err)
	}
	if err := CheckProviderPrincipals(p); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p)
	s := string(b)
	for _, want := range []string{
		`"owner":{"Oidc":{"issuer":"","sub":"person-1","provider":0}}`,
		`{"Oidc":{"issuer":"","sub":"oid-1","required_roles":["VaultSigner"],"provider":1}}`,
		`"providers":[{"iss":"https://privasys.id","aud":"privasys-platform-test","binds":true},{"iss":"https://login.microsoftonline.com/t/v2.0","aud":"client-1","subject_claim":"oid","roles_claim":"roles"}]`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in %s", want, s)
		}
	}
	// A key without providers keeps its old form exactly.
	old, _ := json.Marshal(KeyPolicy{Version: 1, Principals: PrincipalSet{Owner: Principal{Oidc: &OidcPrincipal{Issuer: "https://privasys.id", Sub: "s"}}}})
	if strings.Contains(string(old), "provider") {
		t.Errorf("legacy form changed: %s", old)
	}
	var back KeyPolicy
	if err := json.Unmarshal(b, &back); err != nil || *back.Principals.Managers[0].Oidc.Provider != 1 || len(back.Providers) != 2 {
		t.Fatalf("round trip: %v", err)
	}
}

func TestProviderChecksRefuse(t *testing.T) {
	ok := ProviderEntry{Iss: "https://a.example", Aud: "x"}
	cases := map[string][]ProviderEntry{
		"iss must be an https URL": {{Iss: "http://a.example", Aud: "x"}},
		"aud is empty":             {{Iss: "https://a.example"}},
		"jwks_uri must be":         {{Iss: "https://a.example", Aud: "x", JWKSURI: "http://k"}},
		"named twice":              {ok, ok},
		"at most":                  make([]ProviderEntry, 9),
	}
	for want, ps := range cases {
		if err := CheckProviders(ps); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", want, err)
		}
	}
	legacy := KeyPolicy{Principals: PrincipalSet{Owner: Principal{Oidc: &OidcPrincipal{Sub: "s"}}}, Providers: []ProviderEntry{ok}}
	if err := CheckProviderPrincipals(legacy); err == nil {
		t.Error("a legacy principal on a key with providers was accepted")
	}
	out := KeyPolicy{Principals: PrincipalSet{Owner: AtProvider(1, "s")}, Providers: []ProviderEntry{ok}}
	if err := CheckProviderPrincipals(out); err == nil {
		t.Error("an out-of-range provider was accepted")
	}
}

func TestIsKeyNotFound(t *testing.T) {
	if !IsKeyNotFound(&ErrVaultError{Message: "key not found"}) {
		t.Error("the vault's answer was not recognised")
	}
	for _, m := range []string{"dial: host not found", "key deleted at 1", "policy not found"} {
		if IsKeyNotFound(&ErrVaultError{Message: m}) {
			t.Errorf("%q counted as not found", m)
		}
	}
}
