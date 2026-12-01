// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package vault

import (
	"encoding/json"
	"os"
	"testing"
)

// The vault's published app approval vectors (wire formats §16, §16.4).
func TestAppApprovalVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/app_approval_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		AppPolicy struct {
			AppID    string `json:"app_id"`
			Document string `json:"document"`
			Target   string `json:"target"`
			Seq      uint64 `json:"seq"`
			Approver string `json:"approver"`
			Nonce    string `json:"nonce"`
			Exp      int64  `json:"exp"`
			Text     string `json:"text"`
			VaultOp  string `json:"vault_op"`
		} `json:"app_policy"`
		AppRecovery struct {
			AppID      string `json:"app_id"`
			RecoveryID string `json:"recovery_id"`
			Target     string `json:"target"`
			Approver   string `json:"approver"`
			Nonce      string `json:"nonce"`
			Exp        int64  `json:"exp"`
			Text       string `json:"text"`
			VaultOp    string `json:"vault_op"`
		} `json:"app_recovery"`
		Refused []struct {
			Where   string `json:"where"`
			VaultOp string `json:"vault_op"`
		} `json:"refused"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	p := v.AppPolicy
	if got := AppPolicyTarget([]byte(p.Document)); got != p.Target {
		t.Fatalf("target %s, want %s", got, p.Target)
	}
	b := AppBinding{Op: BindAppPolicy, Handle: AppPolicyHandle(p.AppID), Target: p.Target, PolicyVersion: p.Seq,
		Approver: p.Approver, Nonce: p.Nonce, Exp: p.Exp}
	text, err := b.Text()
	if err != nil || text != p.Text {
		t.Fatalf("app_policy text:\n%s\nwant:\n%s (%v)", text, p.Text, err)
	}
	if op, _ := b.VaultOp(); op != p.VaultOp {
		t.Fatalf("app_policy vault_op %s, want %s", op, p.VaultOp)
	}
	for _, r := range v.Refused {
		if r.Where == "runtime" && r.VaultOp == p.VaultOp {
			t.Fatal("a refused approval has the accepted vault_op")
		}
	}
	r := v.AppRecovery
	rb := AppBinding{Op: BindAppRecovery, Handle: "app:" + r.AppID + ":recover:" + r.RecoveryID, Target: r.Target,
		Approver: r.Approver, Nonce: r.Nonce, Exp: r.Exp}
	if op, err := rb.VaultOp(); err != nil || op != r.VaultOp {
		t.Fatalf("app_recovery vault_op %s, want %s (%v)", op, r.VaultOp, err)
	}
	// A vault operation is never an app binding, and an app operation never a
	// vault binding.
	if _, err := (AppBinding{Op: BindDelete, Handle: "app:x:policy", Target: "t", Approver: "a", Nonce: "n", Exp: 1}).Text(); err == nil {
		t.Fatal("a vault op was accepted as an app binding")
	}
	if BindAppPolicy.valid() {
		t.Fatal("app_policy is a vault operation")
	}
}
