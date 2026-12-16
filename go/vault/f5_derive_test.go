// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

import (
	"encoding/json"
	"strings"
	"testing"
)

// The F5 derivation key's policy is the one agreed on 2026-12-12: the enclave
// (AnyTee) may Mac and ExportKey, exactly, the export being what carries the
// key at a group roll; the owner may only promote, behind a step-up; no
// person may Mac or export; Operations, Mutability and Owner immutable, no
// mutable field for anyone; created exportable.
func TestF5DerivePolicyShape(t *testing.T) {
	for _, promote := range []bool{true, false} {
		p := NewF5DerivePolicy(Principal{Oidc: &OidcPrincipal{Issuer: "https://privasys.id", Sub: "o"}}, AttestationProfile{Name: "av"}, promote)
		want := 1
		if promote {
			want = 2
		}
		if len(p.Operations) != want {
			t.Fatalf("promote=%v rules: %+v", promote, p.Operations)
		}
		tee := p.Operations[0]
		if len(tee.Ops) != 2 || tee.Ops[0] != OpMac || tee.Ops[1] != OpExportKey {
			t.Fatalf("enclave ops: %+v", tee.Ops)
		}
		if len(tee.Principals) != 1 || !tee.Principals[0].AnyTee || len(tee.Requires) != 0 {
			t.Fatalf("enclave rule: %+v", tee)
		}
		for _, r := range p.Operations {
			for _, pr := range r.Principals {
				if pr.AnyTee || pr.Tee != nil {
					continue
				}
				// A person's rule: only the owner's promote, behind a step-up.
				if !pr.Owner || len(r.Ops) != 1 || r.Ops[0] != OpPromoteProfile ||
					len(r.Requires) != 1 || r.Requires[0].OidcStepUp == nil {
					t.Fatalf("a person's rule beyond the owner's promote: %+v", r)
				}
			}
		}
		m := p.Mutability
		if len(m.Immutable) != 3 || len(m.OwnerCan) != 0 || len(m.ManagerCan) != 0 {
			t.Fatalf("mutability: %+v", m)
		}
	}
	if !F5DeriveExportable {
		t.Fatal("an F5 derivation key is created exportable, or it can never move group")
	}
}

// vaultNormalise is the vault's normalise_policy (enclave-os-vault lib.rs):
// a TTL of 0 becomes the default, one above the maximum the maximum, and TEE
// hex is lower-cased. CanonicalPolicy refuses a policy this would change.
func vaultNormalise(p KeyPolicy) KeyPolicy {
	b, _ := json.Marshal(p)
	var q KeyPolicy
	_ = json.Unmarshal(b, &q)
	if q.Lifecycle.TTLSeconds == 0 {
		q.Lifecycle.TTLSeconds = DefaultKeyTTLSeconds
	}
	if q.Lifecycle.TTLSeconds > MaxKeyTTLSeconds {
		q.Lifecycle.TTLSeconds = MaxKeyTTLSeconds
	}
	for _, pr := range q.Principals.Tees {
		if pr.Tee == nil {
			continue
		}
		for i := range pr.Tee.Measurements {
			m := &pr.Tee.Measurements[i]
			m.Mrenclave = strings.ToLower(m.Mrenclave)
			if m.Tdx != nil {
				m.Tdx.Mrtd = strings.ToLower(m.Tdx.Mrtd)
				m.Tdx.Rtmr1 = strings.ToLower(m.Tdx.Rtmr1)
				m.Tdx.Rtmr2 = strings.ToLower(m.Tdx.Rtmr2)
			}
		}
		for i := range pr.Tee.RequiredOIDs {
			pr.Tee.RequiredOIDs[i].Value = strings.ToLower(pr.Tee.RequiredOIDs[i].Value)
		}
	}
	return q
}

// The F5 policies are built in the vault's stored form, so a
// stored policy compares equal to the constructor's (CanonicalPolicy).
func TestF5PoliciesAreInStoredForm(t *testing.T) {
	owner := Principal{Oidc: &OidcPrincipal{Issuer: "https://privasys.id", Sub: "o"}}
	tee := AttestationProfile{
		Name: "av",
		Measurements: []Measurement{{Tdx: &TdxMeasurement{
			Mrtd: strings.Repeat("a1", 48), Rtmr1: strings.Repeat("b2", 48), Rtmr2: strings.Repeat("c3", 48),
		}}},
		RequiredOIDs:          []OidRequirement{{OID: "1.3.6.1.4.1.65230.4.2", Value: strings.Repeat("d4", 32)}},
		AcceptableTCBStatuses: []string{},
	}
	for name, p := range map[string]KeyPolicy{
		"f5 no-prom": NewF5DerivePolicy(owner, tee, false),
		"f5":         NewF5DerivePolicy(owner, tee, true),
	} {
		if p.Lifecycle.TTLSeconds != DefaultKeyTTLSeconds {
			t.Fatalf("%s: ttl %d", name, p.Lifecycle.TTLSeconds)
		}
		a, _ := json.Marshal(p)
		b, _ := json.Marshal(vaultNormalise(p))
		if string(a) != string(b) {
			t.Fatalf("%s: not in stored form\n built %s\nstored %s", name, a, b)
		}
	}
}
