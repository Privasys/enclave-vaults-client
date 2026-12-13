// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// ErrCarryChanged: the source key's policy moved during a carry (an owner's
// narrowing applied). Discard what was written and carry again from a fresh
// read.
var ErrCarryChanged = errors.New("carry: the source key changed during the move; carry again")

// FreezeForCarry freezes handle on this member against widening changes for
// seconds (at most 600), at the policy version the carrier read. The vault
// refuses it if the version moved, if a freeze already holds, or after three
// freezes in an hour. Narrowing changes still apply during it and end it.
// Returns the frozen version and the freeze's end (unix seconds).
func (c *Client) FreezeForCarry(ctx context.Context, handle string, policyVersion uint32, seconds uint64) (uint32, uint64, error) {
	payload, err := json.Marshal(map[string]any{"FreezeForCarry": map[string]any{
		"handle": handle, "policy_version": policyVersion, "seconds": seconds,
	}})
	if err != nil {
		return 0, 0, fmt.Errorf("marshal request: %w", err)
	}
	raw, err := c.sendRaw(ctx, payload)
	if err != nil {
		return 0, 0, err
	}
	var env struct {
		CarryFrozen *struct {
			PolicyVersion uint32 `json:"policy_version"`
			Until         uint64 `json:"until"`
		} `json:"CarryFrozen"`
		Error *string `json:"Error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return 0, 0, fmt.Errorf("decode response: %w", err)
	}
	switch {
	case env.CarryFrozen != nil:
		return env.CarryFrozen.PolicyVersion, env.CarryFrozen.Until, nil
	case env.Error != nil:
		return 0, 0, &ErrVaultError{Message: *env.Error}
	}
	return 0, 0, ErrUnexpectedResponse
}

// SourceState is one source member's policy as a carry saw it: its version
// and the digest of its policy (PolicyDigestJSON of GetPolicyRaw). The digest
// also catches a member restored or forked to another policy at the same
// version.
type SourceState struct {
	Version uint32
	Digest  string
}

// SourceUnchanged reports whether every source member still holds the policy
// the carry read, after the target was written: the same version and the
// same digest. Any difference, a member that cannot answer, or an empty read
// is ErrCarryChanged.
func SourceUnchanged(read []SourceState, after []SourceState) error {
	if len(read) == 0 || len(read) != len(after) {
		return ErrCarryChanged
	}
	for i := range read {
		if read[i] != after[i] || read[i].Digest == "" {
			return ErrCarryChanged
		}
	}
	return nil
}

// DiscardCarry removes a key this enclave just carried to handle, unused,
// because the source changed during the carry (ErrCarryChanged). The vault
// accepts it only for a carried key, from one of its enclaves, unused and at
// most 15 minutes old, and leaves a tombstone: redo the carry to the next
// generation, never to handle again.
func (c *Client) DiscardCarry(ctx context.Context, handle string) error {
	payload, err := json.Marshal(map[string]any{"DiscardCarry": map[string]any{"handle": handle}})
	if err != nil {
		return fmt.Errorf("marshal request: %w", err)
	}
	raw, err := c.sendRaw(ctx, payload)
	if err != nil {
		return err
	}
	var env struct {
		KeyDeleted *json.RawMessage `json:"KeyDeleted"`
		Error      *string          `json:"Error"`
	}
	if string(raw) == `"KeyDeleted"` {
		return nil
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	switch {
	case env.KeyDeleted != nil:
		return nil
	case env.Error != nil:
		return &ErrVaultError{Message: *env.Error}
	}
	return ErrUnexpectedResponse
}
