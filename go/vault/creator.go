// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

import (
	"errors"
	"fmt"
	"strings"
)

// Who created a key (wire formats §17). A vault listing CapabilityKeyCreator
// records, for each key it creates, what it verified when it bound the
// creation grant to its caller, and GetKeyInfo returns it to the key's
// principals. A client that expects a NEW key (a first boot, the new handle of
// a rotation or a move) and finds one already there adopts it only if its own
// enclave created it (CheckOwnCreator).

// CapabilityKeyCreator is published by vaults that record a key's creator.
const CapabilityKeyCreator = "key-creator-v1"

// Creator kinds.
const (
	CreatorTEE         = "tee"
	CreatorHolderOfKey = "holder_of_key"
)

// KeyCreator is a key's creator as a vault recorded it.
type KeyCreator struct {
	Kind string `json:"kind"`
	// For a TEE: the caller certificate's app-id, the quote's measurement
	// (SGX MRENCLAVE or TDX MRTD) and TDX registers, and the certificate's
	// workload image digest. Lowercase hex.
	AppID          string `json:"app_id,omitempty"`
	TEE            string `json:"tee,omitempty"`
	Measurement    string `json:"measurement,omitempty"`
	RTMR1          string `json:"rtmr1,omitempty"`
	RTMR2          string `json:"rtmr2,omitempty"`
	WorkloadDigest string `json:"workload_digest,omitempty"`
	// For a holder of key: the certificate thumbprint.
	CNF string `json:"cnf,omitempty"`
	// The grant's subject and platform.
	GrantSub      string `json:"grant_sub"`
	GrantPlatform string `json:"grant_platform"`
}

// OwnIdentity is what a client knows of itself from its own sealed
// configuration and attested identity, never from a key's policy: its app-id
// and the measurement and registers of the enclave it runs in.
type OwnIdentity struct {
	AppID       string
	Measurement string
	RTMR1       string // TDX only
	RTMR2       string // TDX only
}

// ErrNotOwnCreator: a key the caller expected to be new is already there and
// was not created by the caller's own enclave. Nothing should be adopted.
var ErrNotOwnCreator = errors.New("the key at this handle was not created by this app's own enclave")

// CheckOwnCreator applies the rule for a path that expects a new key and
// found one already there. members is the number of members of the group
// (its endpoint list), and creators holds exactly one entry per member, in
// any order; a member that did not answer is a nil entry, and so is one that
// answered without a creator. A list of another length is refused, so a list
// built from the answers alone can never pass. It passes only when every member answered
// with a TEE creator, all of them identical, naming own's app-id, measurement
// and registers. Holder-of-key creators are refused on these paths.
func CheckOwnCreator(members int, creators []*KeyCreator, own OwnIdentity) error {
	if members < 1 {
		return errors.New("the group has no members: refusing to judge a key's creator")
	}
	if len(creators) != members {
		return fmt.Errorf("%w: %d answers for %d members", ErrNotOwnCreator, len(creators), members)
	}
	if own.AppID == "" || own.Measurement == "" {
		return errors.New("the caller's own identity is incomplete: refusing to judge a key's creator")
	}
	var first *KeyCreator
	for i, c := range creators {
		switch {
		case c == nil:
			return fmt.Errorf("%w: member %d gave no creator (unreachable, an earlier build, or no record)", ErrNotOwnCreator, i)
		case c.Kind != CreatorTEE:
			return fmt.Errorf("%w: member %d says it was created by a %s (%s)", ErrNotOwnCreator, i, c.Kind, c.describe())
		}
		if first == nil {
			first = c
			continue
		}
		if *c != *first {
			return fmt.Errorf("%w: the members disagree on its creator", ErrNotOwnCreator)
		}
	}
	eq := func(a, b string) bool { return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b)) }
	if !eq(first.AppID, own.AppID) {
		return fmt.Errorf("%w: it was created by app %s", ErrNotOwnCreator, first.AppID)
	}
	if !eq(first.Measurement, own.Measurement) || !eq(first.RTMR1, own.RTMR1) || !eq(first.RTMR2, own.RTMR2) {
		return fmt.Errorf("%w: it was created by an enclave with another measurement (%s)", ErrNotOwnCreator, first.describe())
	}
	return nil
}

func (c *KeyCreator) describe() string {
	switch c.Kind {
	case CreatorTEE:
		m := c.Measurement
		if len(m) > 16 {
			m = m[:16] + "…"
		}
		return fmt.Sprintf("app %s, %s %s, for %s on %s", c.AppID, c.TEE, m, c.GrantSub, c.GrantPlatform)
	case CreatorHolderOfKey:
		return fmt.Sprintf("certificate %s, for %s on %s", c.CNF, c.GrantSub, c.GrantPlatform)
	}
	return "an unknown kind"
}
