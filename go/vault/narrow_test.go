// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestNarrowIsSentOnlyWhenAsked(t *testing.T) {
	plain, _ := json.Marshal(renewalCreateKeyReq{Handle: "h"})
	if strings.Contains(string(plain), "narrow") {
		t.Fatalf("a plain renewal names narrow: %s", plain)
	}
	narrowed, _ := json.Marshal(renewalCreateKeyReq{Handle: "h", Narrow: true})
	if !strings.Contains(string(narrowed), `"narrow":true`) {
		t.Fatalf("a narrowed renewal does not say so: %s", narrowed)
	}
}

func TestANarrowedRenewalNeedsTheCarriedPolicyAndItsPredecessor(t *testing.T) {
	exp := true
	c := &Client{}
	for name, r := range map[string]Renewal{
		"in place":       {Predecessor: "a/v1", Narrow: true},
		"no predecessor": {Policy: json.RawMessage(`{}`), SourceBillingID: "b", CarriedExportable: &exp, CarriedKeyType: "RawShare", Narrow: true},
	} {
		if _, err := c.CreateKeyRenewal(context.Background(), "a/v2", []byte{1}, "g", r); err == nil || !strings.Contains(err.Error(), "narrowed") {
			t.Errorf("%s: got %v, want the narrowed-renewal refusal", name, err)
		}
	}
}

func TestAllHaveCapabilityNeedsEveryMember(t *testing.T) {
	with := VaultIdentity{MemberID: "a", Capabilities: []string{CapabilityGenerations, CapabilityCarryNarrow}}
	without := VaultIdentity{MemberID: "b", Capabilities: []string{CapabilityGenerations}}
	if !AllHaveCapability([]VaultIdentity{with, with}, CapabilityCarryNarrow) {
		t.Error("every member lists it, but it was refused")
	}
	if AllHaveCapability([]VaultIdentity{with, without}, CapabilityCarryNarrow) {
		t.Error("a mixed group passed")
	}
	if AllHaveCapability(nil, CapabilityCarryNarrow) {
		t.Error("no members passed")
	}
}
