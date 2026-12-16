// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

// An app's F5 derivation key: an HmacSha256Key at
// apps.privasys.org/<app id hex>/f5/derive. The vault's side is
// enclave-os-mini crates/enclave-os-vault f5_key.rs.

import (
	"context"
	"encoding/json"
	"fmt"
)

// NewF5DerivePolicy is the one policy shape for an app's F5 derivation key
// (an HmacSha256Key at apps.privasys.org/<app id hex>/f5/derive), created with
// the exportable flag set (F5DeriveExportable): the enclave tee (and any
// release of it the owner later promotes) may Mac and ExportKey, the export
// being what carries the key to a new vault group at a roll; with
// ownerPromote, the owner may promote a new measurement behind a WebAuthn
// step-up; no person may export or use the key; Operations, Mutability and
// Owner immutable, and no person may change any field. The vault never
// expires this key; old enclaves are retired with RetireTee.
func NewF5DerivePolicy(owner Principal, tee AttestationProfile, ownerPromote bool) KeyPolicy {
	ops := []OperationRule{{
		Ops:        []Operation{OpMac, OpExportKey},
		Principals: []PrincipalRef{RefAnyTee()},
	}}
	if ownerPromote {
		ops = append(ops, OperationRule{
			Ops:        []Operation{OpPromoteProfile},
			Principals: []PrincipalRef{RefOwner()},
			Requires: []Condition{{OidcStepUp: &OidcStepUpCond{
				RequiredAmr: []string{"webauthn"}, OperationBound: true, FreshForSeconds: 300, Binding: 2,
			}}},
		})
	}
	t := tee
	// The TTL the vault stores for a policy without one, so the policy is in
	// stored form as built (the vault never expires an F5 derivation key).
	return KeyPolicy{
		Version:    1,
		Principals: PrincipalSet{Owner: owner, Tees: []Principal{{Tee: &t}}},
		Operations: ops,
		Mutability: Mutability{Immutable: []PolicyField{FieldOperations, FieldMutability, FieldOwner}},
		Lifecycle:  Lifecycle{TTLSeconds: DefaultKeyTTLSeconds},
	}
}

// F5DeriveExportable is the exportable flag an F5 derivation key is created
// with. A key created without it can never be exported, so never carried to
// another group: it would be lost when its group retires.
const F5DeriveExportable = true

// RetireTee removes enclave teeIndex (its position in GetPolicy's tees) from
// an F5 derivation key on this member. The owner's approval
// binds op BindRetireTee with target ProfileBindingDigest of that profile;
// a member whose tees[teeIndex] has another digest refuses it. Returns the
// new policy version.
func (c *Client) RetireTee(ctx context.Context, handle string, teeIndex uint32) (uint32, error) {
	payload, err := json.Marshal(map[string]any{"RetireTee": map[string]any{
		"handle": handle, "tee_index": teeIndex, "binding": c.bindingFor(ctx),
	}})
	if err != nil {
		return 0, fmt.Errorf("marshal request: %w", err)
	}
	raw, err := c.sendRaw(ctx, payload)
	if err != nil {
		return 0, err
	}
	var env struct {
		PolicyUpdated *struct {
			PolicyVersion uint32 `json:"policy_version"`
		} `json:"PolicyUpdated"`
		Error *string `json:"Error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return 0, fmt.Errorf("decode response: %w", err)
	}
	switch {
	case env.PolicyUpdated != nil:
		return env.PolicyUpdated.PolicyVersion, nil
	case env.Error != nil:
		return 0, &ErrVaultError{Message: *env.Error}
	}
	return 0, ErrUnexpectedResponse
}
