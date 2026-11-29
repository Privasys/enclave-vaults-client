// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
)

// The approvals a context carries ride in the binding of every gated
// request, beside the members (wire formats §13.3), and only there.
func TestApprovalsRideInTheBinding(t *testing.T) {
	c := &Client{opts: DialOptions{BindingMembers: []string{memberA}}}
	zero := uint32(0)
	a := []ApprovalEntry{{
		Approver: PrincipalRef{Manager: &zero},
		Proof: ApprovalProof{Holder: &HolderProof{
			DeviceID: strings.Repeat("d", 64), HolderHead: strings.Repeat("e", 64),
			Nonce: "AAAAAAAAAAAAAAAAAAAAAA", Exp: 100, Signature: "c2ln",
		}},
	}}
	ctx := WithApprovals(context.Background(), a)
	raw, err := c.deleteKeyAfterPayload(ctx, "apps/x/v1", "apps/x/v2", "-")
	if err != nil {
		t.Fatal(err)
	}
	want := `"binding":{"members":["` + memberA + `"],"approvals":[{"approver":{"Manager":0},"proof":{"Holder":{"device_id":"` +
		strings.Repeat("d", 64) + `","holder_head":"` + strings.Repeat("e", 64) +
		`","nonce":"AAAAAAAAAAAAAAAAAAAAAA","exp":100,"signature":"c2ln"}}}]}`
	if !strings.Contains(string(raw), want) {
		t.Fatalf("got %s\nwant it to contain %s", raw, want)
	}
	// Without them, or without members, nothing changes.
	plain, _ := c.deleteKeyAfterPayload(context.Background(), "apps/x/v1", "apps/x/v2", "-")
	if strings.Contains(string(plain), "approvals") {
		t.Fatalf("approvals without a context: %s", plain)
	}
	if b := (&Client{}).bindingFor(ctx); b != nil {
		t.Fatal("approvals sent without a member set")
	}
}

// Policies naming a holder and an Approvals condition read and write in the
// vault's shapes.
func TestHolderPolicyShapes(t *testing.T) {
	raw := `{"principals":{"owner":{"Oidc":{"issuer":"i","sub":"s"}},"managers":[{"Holder":{"holder_id":"` + strings.Repeat("a", 64) + `"}}]},` +
		`"operations":[{"ops":["DeleteKey"],"principals":["Owner"],"requires":[{"Approvals":{"from":[{"Manager":0}],"min_distinct":1,"distinct_from_proposer":false}}]}]}`
	var p KeyPolicy
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	if p.Principals.Managers[0].Holder == nil || p.Operations[0].Requires[0].Approvals == nil {
		t.Fatalf("parsed %+v", p)
	}
	out, _ := json.Marshal(p.Operations[0].Requires[0])
	if string(out) != `{"Approvals":{"from":[{"Manager":0}],"min_distinct":1,"distinct_from_proposer":false}}` {
		t.Fatalf("condition written as %s", out)
	}
}

func TestHolderAndDeviceIDs(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	id, err := HolderID(pub)
	if err != nil || len(id) != 64 {
		t.Fatal(id, err)
	}
	if _, err := HolderID(pub[:31]); err == nil {
		t.Fatal("short root accepted")
	}
	if _, err := DeviceID(make([]byte, 65)); err == nil {
		t.Fatal("a non-SEC1 key accepted")
	}
	if StatementHash("x") != "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881" {
		t.Fatal("statement hash")
	}
}
