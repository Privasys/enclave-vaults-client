// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package vault

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

// Approvals of an app's own operations (wire formats §16): the same approval
// text as a vault operation, naming no vaults. A vault refuses a text that does
// not name it, so an app approval can never act on a key; the app (or Drive)
// rebuilds the text with no members, so a vault approval never matches there.
const (
	// BindAppPolicy approves a signed app policy document.
	BindAppPolicy BindingOp = "app_policy"
	// BindAppRecovery approves a Drive tenant recovery.
	BindAppRecovery BindingOp = "app_recovery"
)

// AppPolicyHandle is the handle an app policy approval binds.
func AppPolicyHandle(appID string) string {
	return "app:" + strings.ToLower(appID) + ":policy"
}

// AppPolicyTarget is the hex SHA-256 of the policy document bytes exactly as
// signed and stored, never a re-encoded copy (wire formats §16.4).
func AppPolicyTarget(document []byte) string {
	sum := sha256.Sum256(document)
	return hex.EncodeToString(sum[:])
}

// AppBinding is an app operation's approval: no members, an OIDC or holder
// approver, the app's handle, the operation's target.
type AppBinding struct {
	Op            BindingOp // BindAppPolicy or BindAppRecovery
	Handle        string
	Target        string
	PolicyVersion uint64 // the document's seq; 0 for a recovery
	Approver      string
	HolderHead    string // "" is written as "-"
	Nonce         string
	Exp           int64
}

// Text is the approval text with a member count of 0.
func (b AppBinding) Text() (string, error) {
	if b.Op != BindAppPolicy && b.Op != BindAppRecovery {
		return "", errors.New("app binding: the operation is not an app operation")
	}
	if b.Handle == "" || b.Target == "" || b.Approver == "" || b.Nonce == "" {
		return "", errors.New("app binding: handle, target, approver and nonce are required")
	}
	if !strings.HasPrefix(b.Handle, "app:") {
		return "", errors.New("app binding: the handle is not an app handle")
	}
	if b.Exp <= 0 {
		return "", errors.New("app binding: no expiry")
	}
	lines := []string{
		bindingV2Domain, "0",
		string(b.Op), b.Handle, b.Target,
		strconv.FormatUint(b.PolicyVersion, 10),
		b.Approver, orDash(b.HolderHead), b.Nonce,
		strconv.FormatInt(b.Exp, 10),
	}
	for _, l := range lines {
		if l == "" || strings.ContainsAny(l, "\n\r") {
			return "", errors.New("app binding: a value is empty or contains a line break")
		}
	}
	return strings.Join(lines, "\n"), nil
}

// VaultOp is b64u(SHA-256(text)), the vault_op claim of the approval token.
func (b AppBinding) VaultOp() (string, error) {
	t, err := b.Text()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(t))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}
