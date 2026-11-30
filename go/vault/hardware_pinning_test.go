// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// Hardware pinning (wire formats §14), against the vault's own vectors: the
// stored forms digest as the vault says, and the profile keeps the list
// through this client's types.
func TestHardwarePinningVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/v2_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		H struct {
			Plain    string `json:"stored_form_without_pinning"`
			PlainPD  string `json:"stored_pd_without_pinning"`
			Pinned   string `json:"stored_form_pinned"`
			PinnedPD string `json:"stored_pd_pinned"`
		} `json:"hardware_pinning"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ form, pd string }{{v.H.Plain, v.H.PlainPD}, {v.H.Pinned, v.H.PinnedPD}} {
		got, err := PolicyDigestJSON([]byte(c.form))
		if err != nil || got != c.pd {
			t.Fatalf("pd %q, want %q (%v)", got, c.pd, err)
		}
	}
	var p struct {
		Principals struct {
			Tees []struct {
				Tee AttestationProfile `json:"Tee"`
			} `json:"tees"`
		} `json:"principals"`
	}
	if err := json.Unmarshal([]byte(v.H.Pinned), &p); err != nil {
		t.Fatal(err)
	}
	want := []string{"00112233445566778899aabbccddeeff", "ffeeddccbbaa99887766554433221100"}
	if got := p.Principals.Tees[0].Tee.AllowedPlatformIDs; !reflect.DeepEqual(got, want) {
		t.Fatalf("allowed_platform_ids %v", got)
	}
	// Empty: absent on the wire, as the vault stores it.
	b, _ := json.Marshal(AttestationProfile{Name: "x"})
	if json.Valid(b) && containsKey(b, "allowed_platform_ids") {
		t.Fatalf("empty list sent: %s", b)
	}
}

func containsKey(b []byte, k string) bool {
	var m map[string]json.RawMessage
	_ = json.Unmarshal(b, &m)
	_, ok := m[k]
	return ok
}
