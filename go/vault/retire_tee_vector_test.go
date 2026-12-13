// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

import (
	"strings"
	"testing"
)

// The retire_tee binding (synthetic values), shared with the wallet and
// privasys.id so all three build the same bytes.
func TestRetireTeeBindingVector(t *testing.T) {
	p := AttestationProfile{
		Name:         "attribute-verifier v41",
		Measurements: []Measurement{{Tdx: &TdxMeasurement{Mrtd: strings.Repeat("a1", 48), Rtmr1: strings.Repeat("b2", 48), Rtmr2: strings.Repeat("c3", 48)}}},
		RequiredOIDs: []OidRequirement{
			{OID: "1.3.6.1.4.1.65230.4.1", Value: "304e0fe62f80473aa8c768916de8db65"},
			{OID: "1.3.6.1.4.1.65230.4.2", Value: "7a1bd460f690c89abf644c435b1083ffd704db17da172745a70bbda6c8e64e5f"},
		},
	}
	const digest = "b19293ee7215e846f3f885f56ba158049a5a078180c5a0eca91bc13d0b8414fb"
	if got := ProfileBindingDigest(p); got != digest {
		t.Fatalf("digest %s", got)
	}
	b := BindingV2{
		Members: []string{strings.Repeat("11", 32), strings.Repeat("22", 32), strings.Repeat("33", 32), strings.Repeat("44", 32)},
		Op:      BindRetireTee, Handle: "apps.privasys.org/304e0fe62f80473aa8c768916de8db65/f5/derive",
		Target: digest, PolicyVersion: 3, Approver: "TestHolderId0123456789abcdefABCDEF-_xyzQ",
		HolderHead: strings.Repeat("ab", 32), Nonce: "AAECAwQFBgcICQoLDA0ODw", Exp: 1797300000,
	}
	want := "privasys-vault-approval/v2\n4\n" + strings.Repeat("11", 32) + "\n" + strings.Repeat("22", 32) + "\n" +
		strings.Repeat("33", 32) + "\n" + strings.Repeat("44", 32) + "\nretire_tee\n" +
		"apps.privasys.org/304e0fe62f80473aa8c768916de8db65/f5/derive\n" + digest + "\n3\n" +
		"TestHolderId0123456789abcdefABCDEF-_xyzQ\n" + strings.Repeat("ab", 32) + "\nAAECAwQFBgcICQoLDA0ODw\n1797300000"
	txt, err := b.Text()
	if err != nil || txt != want {
		t.Fatalf("text %q %v", txt, err)
	}
	op, err := b.VaultOp()
	if err != nil {
		t.Fatal(err)
	}
	if op != "vExkNiP4vqP6qRtwi0crPFhuSruxwII5OrNz9J1P85Y" {
		t.Fatalf("vault_op %s", op)
	}
}
