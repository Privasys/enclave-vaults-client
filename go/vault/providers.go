// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

import (
	"errors"
	"fmt"
	"strings"
)

// Providers on a key (wire formats §15.2): a key may name the identity
// providers its people sign in with. Each Oidc principal of such a key names
// its provider by index (OidcPrincipal.Provider), and the vault checks that
// provider's tokens itself, against its published keys. A key without
// providers uses the vault's default provider, as before.

// MaxProviders is the most providers a key may name.
const MaxProviders = 8

// ProviderEntry is one provider a key trusts: an issuer plus an audience.
// Empty optional fields take the vault's defaults: subject_claim "sub",
// roles_claim "roles", key set by OIDC discovery from Iss, verification
// "standard", wallet_copy true.
type ProviderEntry struct {
	Iss string `json:"iss"`
	Aud string `json:"aud"`
	// SubjectClaim is the claim that names the person (Entra: "oid").
	SubjectClaim string `json:"subject_claim,omitempty"`
	// RolesClaim is the claim that carries roles or groups, matched verbatim.
	RolesClaim string `json:"roles_claim,omitempty"`
	// JWKSURI is the key set URL; empty: OIDC discovery from Iss.
	JWKSURI string `json:"jwks_uri,omitempty"`
	// Binds: the provider binds the operation into its tokens (vault_op), so
	// its people can approve through it. privasys.id binds; Entra does not.
	Binds bool `json:"binds,omitempty"`
	// WalletCopy: whether a key approved through this provider may be copied
	// to a phone (§10). Nil: true.
	WalletCopy *bool `json:"wallet_copy,omitempty"`
}

// CheckProviders applies the vault's own checks (enclave-os-vault
// providers::check_providers) before anything is sent.
func CheckProviders(ps []ProviderEntry) error {
	if len(ps) > MaxProviders {
		return fmt.Errorf("a key names at most %d providers", MaxProviders)
	}
	for i, p := range ps {
		if !strings.HasPrefix(p.Iss, "https://") || len(p.Iss) <= len("https://") {
			return fmt.Errorf("provider %d: iss must be an https URL", i)
		}
		if p.Aud == "" {
			return fmt.Errorf("provider %d: aud is empty", i)
		}
		if p.JWKSURI != "" && !strings.HasPrefix(p.JWKSURI, "https://") {
			return fmt.Errorf("provider %d: jwks_uri must be an https URL", i)
		}
		for _, q := range ps[:i] {
			if q.Iss == p.Iss && q.Aud == p.Aud {
				return fmt.Errorf("provider %d: the same issuer and audience are named twice", i)
			}
		}
	}
	return nil
}

// AtProvider is an Oidc principal at the key's provider i: its issuer is
// empty (the vault reads the provider's), its subject is the value of that
// provider's subject claim.
func AtProvider(i uint32, sub string, roles ...string) Principal {
	return Principal{Oidc: &OidcPrincipal{Sub: sub, RequiredRoles: roles, Provider: &i}}
}

// CheckProviderPrincipals checks that a policy with providers names every
// Oidc principal's provider by index, within range, as the vault requires.
func CheckProviderPrincipals(p KeyPolicy) error {
	if len(p.Providers) == 0 {
		return nil
	}
	all := append([]Principal{p.Principals.Owner}, p.Principals.Managers...)
	all = append(all, p.Principals.Auditors...)
	for _, pr := range all {
		if pr.Oidc == nil {
			continue
		}
		if pr.Oidc.Provider == nil {
			return errors.New("a key that lists providers names each principal's provider by index")
		}
		if int(*pr.Oidc.Provider) >= len(p.Providers) {
			return fmt.Errorf("provider %d is not one of the key's providers", *pr.Oidc.Provider)
		}
		if pr.Oidc.Issuer != "" {
			return errors.New("a principal at one of the key's providers names no issuer")
		}
	}
	return nil
}
