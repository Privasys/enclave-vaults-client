// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// testdata/credential_vectors.json is the vault's own output (enclave-os-vault
// testdata/credential_vectors.json, which a vault test asserts its code
// produces): the Go verifier must agree with every case.
func TestCredentialVectorsHold(t *testing.T) {
	raw, err := os.ReadFile("testdata/credential_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Credential      CredentialPrincipal `json:"credential"`
		EnrolmentText   string              `json:"enrolment_text"`
		ApprovalBinding struct {
			Members       []string `json:"members"`
			Op            string   `json:"op"`
			Handle        string   `json:"handle"`
			Target        string   `json:"target"`
			PolicyVersion uint64   `json:"policy_version"`
			Approver      string   `json:"approver"`
			HolderHead    string   `json:"holder_head"`
			Nonce         string   `json:"nonce"`
			Exp           int64    `json:"exp"`
			Text          string   `json:"text"`
		} `json:"approval_binding"`
		Cases []struct {
			Name          string              `json:"name"`
			Text          string              `json:"text"`
			Assertion     CredentialAssertion `json:"assertion"`
			Expect        string              `json:"expect"`
			ErrorContains string              `json:"error_contains"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	b := v.ApprovalBinding
	if b.Approver != CredentialApprover(v.Credential.CredentialID) {
		t.Fatalf("approver line %q", b.Approver)
	}
	text, err := BindingV2{Members: b.Members, Op: BindingOp(b.Op), Handle: b.Handle, Target: b.Target,
		PolicyVersion: b.PolicyVersion, Approver: b.Approver, HolderHead: "", Nonce: b.Nonce, Exp: b.Exp}.Text()
	if err != nil || text != b.Text {
		t.Fatalf("the approval text differs: %v\n%q\n%q", err, text, b.Text)
	}
	if !strings.HasPrefix(v.EnrolmentText, EnrolDomain+"\n") {
		t.Fatalf("enrolment text %q", v.EnrolmentText)
	}
	if got := EnrolText("users/test-subject-1/credential-vector", strings.Repeat("a", 64)); got != v.EnrolmentText {
		t.Fatalf("EnrolText %q, vector %q", got, v.EnrolmentText)
	}
	if len(v.Cases) < 5 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		err := VerifyCredentialAssertion(v.Credential, c.Assertion, c.Text)
		switch c.Expect {
		case "accepted":
			if err != nil {
				t.Errorf("%s: refused: %v", c.Name, err)
			}
		case "refused":
			if err == nil || !strings.Contains(err.Error(), c.ErrorContains) {
				t.Errorf("%s: want an error containing %q, got %v", c.Name, c.ErrorContains, err)
			}
		default:
			t.Fatalf("%s: unknown expectation %q", c.Name, c.Expect)
		}
	}
}

// The wire shapes match the vault's serde forms exactly.
func TestCredentialWireShapes(t *testing.T) {
	m := uint32(1)
	e := ApprovalEntry{Approver: PrincipalRef{Manager: &m}, Proof: ApprovalProof{Credential: &CredentialProof{
		CredentialID: "aWQ", Nonce: "bm9uY2U", Exp: 5, AuthenticatorData: "YWQ", Signature: "c2ln"}}}
	got, _ := json.Marshal(e)
	want := `{"approver":{"Manager":1},"proof":{"Credential":{"credential_id":"aWQ","nonce":"bm9uY2U","exp":5,"authenticator_data":"YWQ","signature":"c2ln"}}}`
	if string(got) != want {
		t.Fatalf("proof\n%s\n%s", got, want)
	}
	p, _ := json.Marshal(Principal{Credential: &CredentialPrincipal{CredentialID: "aWQ", PublicKey: "cGs"}})
	if string(p) != `{"Credential":{"credential_id":"aWQ","public_key":"cGs"}}` {
		t.Fatalf("principal %s", p)
	}
	en, _ := json.Marshal(Enrolment{Approver: PrincipalRef{Manager: &m}, Assertion: CredentialAssertion{AuthenticatorData: "YWQ", Signature: "c2ln"}})
	if string(en) != `{"approver":{"Manager":1},"assertion":{"authenticator_data":"YWQ","signature":"c2ln"}}` {
		t.Fatalf("enrolment %s", en)
	}
	// The binding carries enrolments from the context.
	c := &Client{opts: DialOptions{BindingMembers: []string{strings.Repeat("1", 64)}}}
	ctx := WithEnrolments(context.Background(), []Enrolment{{Approver: PrincipalRef{Manager: &m}}})
	if b := c.bindingFor(ctx); b == nil || len(b.Enrolments) != 1 {
		t.Fatal("enrolments not carried")
	}
}

func TestParseCOSEKeyRefusesOthers(t *testing.T) {
	for _, bad := range []string{"", "oA", "pQECAyYgASFYIA"} {
		if _, err := ParseCOSEKey(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
