// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// Pinned wallet holders (wire formats §7, §13): a Holder principal consents
// to an operation with a phone's signature over the operation's binding v2
// text, which the vault verifies itself against the holder record it keeps.

// HolderPrincipal names a pinned wallet holder in a person slot (owner,
// managers, auditors). It never makes a request; it approves through an
// Approvals condition.
type HolderPrincipal struct {
	HolderID string `json:"holder_id"`
}

// ApprovalsCond is satisfied when at least MinDistinct of the slots in From
// each present a valid proof over the operation (wire formats §13.2). In
// this vault build every slot named holds a Holder.
type ApprovalsCond struct {
	From                 []PrincipalRef `json:"from"`
	MinDistinct          uint32         `json:"min_distinct"`
	DistinctFromProposer bool           `json:"distinct_from_proposer"`
}

// ApprovalEntry is one approver's proof, carried in a request's binding
// (wire formats §13.3).
type ApprovalEntry struct {
	Approver PrincipalRef  `json:"approver"`
	Proof    ApprovalProof `json:"proof"`
}

// ApprovalProof is the kind of proof (wire formats §13.3, §15.4): exactly one
// field is set.
type ApprovalProof struct {
	Holder     *HolderProof     `json:"Holder,omitempty"`
	Relayed    *RelayedProof    `json:"Relayed,omitempty"`
	Credential *CredentialProof `json:"Credential,omitempty"`
}

// HolderProof is a phone approval: the binding v2 text with
// Approver = holder_id, HolderHead, Nonce and Exp, signed (DER ECDSA P-256
// SHA-256, b64url) by the phone's approval key.
type HolderProof struct {
	DeviceID   string            `json:"device_id"`
	HolderHead string            `json:"holder_head"`
	Nonce      string            `json:"nonce"`
	Exp        int64             `json:"exp"`
	Signature  string            `json:"signature"`
	Statements []SignedStatement `json:"statements,omitempty"`
}

// SignedStatement is a holder statement and its signer's signature (b64url):
// Ed25519 by the root, DER ECDSA P-256 by a phone.
type SignedStatement struct {
	Text      string `json:"text"`
	Signature string `json:"signature"`
}

// HolderRecordInfo is what a vault holds for a holder: its statements, in the
// order received, and the head of the winning line ("" before a genesis).
type HolderRecordInfo struct {
	HolderID   string            `json:"holder_id"`
	Head       string            `json:"head"`
	Statements []SignedStatement `json:"statements"`
}

type approvalsKey struct{}

// WithApprovals returns a context whose gated requests (export, delete,
// delete after, update_policy_from, promote) carry these approvals in their
// binding. They need DialOptions.BindingMembers too.
func WithApprovals(ctx context.Context, approvals []ApprovalEntry) context.Context {
	return context.WithValue(ctx, approvalsKey{}, append([]ApprovalEntry(nil), approvals...))
}

// bindingFor is the binding of a gated request: the members, and any
// approvals the context carries.
func (c *Client) bindingFor(ctx context.Context) *bindingMembers {
	b := c.bindingMembers()
	if b == nil {
		return nil
	}
	if a, ok := ctx.Value(approvalsKey{}).([]ApprovalEntry); ok && len(a) > 0 {
		b.Approvals = a
	}
	if e, ok := ctx.Value(enrolmentsKey{}).([]Enrolment); ok && len(e) > 0 {
		b.Enrolments = e
	}
	return b
}

// PutHolderStatements delivers holder statements to this vault (wire formats
// §13.5) and returns the record it now holds. Unauthenticated at the vault:
// each statement proves itself by its signature.
func (c *Client) PutHolderStatements(ctx context.Context, holderID string, statements []SignedStatement) (HolderRecordInfo, error) {
	if len(statements) == 0 {
		return HolderRecordInfo{}, errors.New("put holder statements: none given")
	}
	return c.holderCall(ctx, map[string]any{"PutHolderStatements": map[string]any{
		"holder_id": holderID, "statements": statements,
	}})
}

// GetHolderRecord reads this vault's record for a holder.
func (c *Client) GetHolderRecord(ctx context.Context, holderID string) (HolderRecordInfo, error) {
	return c.holderCall(ctx, map[string]any{"GetHolderRecord": map[string]string{"holder_id": holderID}})
}

func (c *Client) holderCall(ctx context.Context, req any) (HolderRecordInfo, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return HolderRecordInfo{}, fmt.Errorf("marshal request: %w", err)
	}
	raw, err := c.sendRaw(ctx, body)
	if err != nil {
		return HolderRecordInfo{}, err
	}
	var env struct {
		HolderRecord *struct {
			HolderID   string            `json:"holder_id"`
			Head       *string           `json:"head"`
			Statements []SignedStatement `json:"statements"`
		} `json:"HolderRecord"`
		Error *string `json:"Error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return HolderRecordInfo{}, fmt.Errorf("decode response: %w", err)
	}
	if env.Error != nil {
		return HolderRecordInfo{}, &ErrVaultError{Message: *env.Error}
	}
	if env.HolderRecord == nil {
		return HolderRecordInfo{}, ErrUnexpectedResponse
	}
	out := HolderRecordInfo{HolderID: env.HolderRecord.HolderID, Statements: env.HolderRecord.Statements}
	if env.HolderRecord.Head != nil {
		out.Head = *env.HolderRecord.Head
	}
	return out, nil
}

// HolderID is hex SHA-256("privasys-holder-v1\n" || root), with root the
// holder's Ed25519 root public key.
func HolderID(root ed25519.PublicKey) (string, error) {
	if len(root) != ed25519.PublicKeySize {
		return "", errors.New("holder id: the root is not an Ed25519 public key")
	}
	h := sha256.New()
	h.Write([]byte("privasys-holder-v1\n"))
	h.Write(root)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// DeviceID is hex SHA-256("privasys-device-v1\n" || approval key), with the
// phone's approval key as a SEC1 uncompressed P-256 point.
func DeviceID(approvalKeySEC1 []byte) (string, error) {
	if len(approvalKeySEC1) != 65 || approvalKeySEC1[0] != 0x04 {
		return "", errors.New("device id: not a SEC1 uncompressed P-256 point")
	}
	h := sha256.New()
	h.Write([]byte("privasys-device-v1\n"))
	h.Write(approvalKeySEC1)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// StatementHash is hex SHA-256 of a statement text: what prev and
// holder_head name.
func StatementHash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}
