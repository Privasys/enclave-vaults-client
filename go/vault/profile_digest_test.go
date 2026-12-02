// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

import (
	"encoding/json"
	"os"
	"testing"
)

// The promote target of a profile with and without pinned platforms, against
// the vault's own vectors (wire formats §14.4, §14.5).
func TestProfileBindingDigestVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/v2_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		H struct {
			Plain     string `json:"stored_form_without_pinning"`
			Pinned    string `json:"stored_form_pinned"`
			PlainDig  string `json:"profile_binding_digest_without_pinning"`
			PinnedDig string `json:"profile_binding_digest_pinned"`
		} `json:"hardware_pinning"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	tee := func(form string) AttestationProfile {
		var p struct {
			Principals struct {
				Tees []struct {
					Tee AttestationProfile `json:"Tee"`
				} `json:"tees"`
			} `json:"principals"`
		}
		if err := json.Unmarshal([]byte(form), &p); err != nil || len(p.Principals.Tees) != 1 {
			t.Fatalf("the vector's profile: %v", err)
		}
		return p.Principals.Tees[0].Tee
	}
	if got := ProfileBindingDigest(tee(v.H.Plain)); got != v.H.PlainDig {
		t.Fatalf("without pinning: %s, want %s", got, v.H.PlainDig)
	}
	pinned := tee(v.H.Pinned)
	if got := ProfileBindingDigest(pinned); got != v.H.PinnedDig {
		t.Fatalf("pinned: %s, want %s", got, v.H.PinnedDig)
	}
	// Case and order of the platform list change nothing.
	pinned.AllowedPlatformIDs = []string{"FFEEDDCCBBAA99887766554433221100", "00112233445566778899aabbccddeeff"}
	if got := ProfileBindingDigest(pinned); got != v.H.PinnedDig {
		t.Fatalf("reordered, upper case: %s", got)
	}
	// A TDX profile with an OID: each register and the OID are lines.
	tdx := AttestationProfile{Measurements: []Measurement{{Tdx: &TdxMeasurement{Mrtd: "AA", Rtmr1: "bb", Rtmr2: "cc"}}},
		RequiredOIDs: []OidRequirement{{OID: "1.3.6.1.4.1.65230.3.6", Value: "0A"}}}
	other := tdx
	other.RequiredOIDs = []OidRequirement{{OID: "1.3.6.1.4.1.65230.3.6", Value: "0b"}}
	if ProfileBindingDigest(tdx) == ProfileBindingDigest(other) {
		t.Fatal("the OID value is not in the digest")
	}
}
