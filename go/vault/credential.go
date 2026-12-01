// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// Pinned security keys (wire formats §15.4, §15.5): a Credential principal
// consents to an operation with a security key's signature over the
// operation's binding v2 text, which the vault verifies itself. The key is
// registered to the relying party ApprovalRPID, which is not a web domain, and
// signs authenticator_data || SHA-256(text): the approver's own client hands
// it the text's hash as the client data hash, over CTAP or the platform's
// native API, never through a browser.

// ApprovalRPID is the relying party every pinned credential is registered to.
// A browser can never ask a key to sign under it.
const ApprovalRPID = "privasys-vault:"

// EnrolDomain is the first line of the text a new credential signs when it is
// pinned (proof of possession).
const EnrolDomain = "privasys-vault-enrol/v1"

// CredentialPrincipal names a pinned security key in a manager or auditor
// slot. It never makes a request; it approves through an Approvals condition.
type CredentialPrincipal struct {
	// CredentialID is the key's credential id, base64url.
	CredentialID string `json:"credential_id"`
	// PublicKey is the credential's COSE public key, base64url (ES256 or EdDSA).
	PublicKey string `json:"public_key"`
	// Label is what the owner calls it; shown, never checked.
	Label string `json:"label,omitempty"`
	// EnrolledBy is the provider that vouched for the person at enrolment.
	EnrolledBy *EnrolledBy `json:"enrolled_by,omitempty"`
}

// EnrolledBy is who a provider said the person was when a credential was
// pinned.
type EnrolledBy struct {
	Provider uint32 `json:"provider"`
	Sub      string `json:"sub"`
}

// CredentialAssertion is a security key's signature over a vault text: the
// authenticator data and the signature over authenticator_data ||
// SHA-256(text), each base64url.
type CredentialAssertion struct {
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
}

// CredentialProof is a pinned credential's approval: the binding v2 text with
// Approver = CredentialApprover(CredentialID), Nonce and Exp, signed. On the
// wire the assertion's fields sit beside the others.
type CredentialProof struct {
	CredentialID      string `json:"credential_id"`
	Nonce             string `json:"nonce"`
	Exp               int64  `json:"exp"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
}

// RelayedProof is a binding provider's token whose vault_op binds the
// operation, for an Oidc slot (wire formats §15.4).
type RelayedProof struct {
	Token string `json:"token"`
}

// Enrolment proves that a credential being pinned is held: a signature by it
// over EnrolText(handle, PD(new policy)), and, when the credential names
// EnrolledBy, a fresh token from that provider for that subject.
type Enrolment struct {
	Approver   PrincipalRef        `json:"approver"`
	Assertion  CredentialAssertion `json:"assertion"`
	VouchToken string              `json:"vouch_token,omitempty"`
}

// CredentialApprover is the approver line of a credential approval.
func CredentialApprover(credentialID string) string {
	return "credential:" + credentialID
}

// EnrolText is the text a new credential signs when pinned.
func EnrolText(handle, newPD string) string {
	return EnrolDomain + "\n" + handle + "\n" + newPD
}

type enrolmentsKey struct{}

// WithEnrolments returns a context whose policy update carries these
// enrolments in its binding (a rules change that pins credentials).
func WithEnrolments(ctx context.Context, enrolments []Enrolment) context.Context {
	return context.WithValue(ctx, enrolmentsKey{}, append([]Enrolment(nil), enrolments...))
}

// VerifyCredentialAssertion checks a, a signature by the credential p over
// text, as the vault does: the relying party is ApprovalRPID, user presence
// and user verification are set, and the signature over
// authenticator_data || SHA-256(text) verifies with p's public key.
func VerifyCredentialAssertion(p CredentialPrincipal, a CredentialAssertion, text string) error {
	ad, err := b64u(a.AuthenticatorData)
	if err != nil {
		return errors.New("authenticator_data is not base64url")
	}
	sig, err := b64u(a.Signature)
	if err != nil {
		return errors.New("signature is not base64url")
	}
	if len(ad) < 37 {
		return errors.New("authenticator data is too short")
	}
	rp := sha256.Sum256([]byte(ApprovalRPID))
	if string(ad[:32]) != string(rp[:]) {
		return errors.New("the signature is for another relying party")
	}
	if ad[32]&0x01 == 0 {
		return errors.New("user presence (UP) is not set")
	}
	if ad[32]&0x04 == 0 {
		return errors.New("user verification (UV) is not set")
	}
	h := sha256.Sum256([]byte(text))
	signed := append(append([]byte(nil), ad...), h[:]...)
	key, err := ParseCOSEKey(p.PublicKey)
	if err != nil {
		return err
	}
	if !key.Verify(signed, sig) {
		return errors.New("the credential's signature does not verify")
	}
	return nil
}

// COSEKey is a pinned credential's public key: P-256 (ES256) or Ed25519.
type COSEKey struct {
	P256    *ecdsa.PublicKey
	Ed25519 ed25519.PublicKey
}

// Verify checks sig over msg: DER ECDSA over SHA-256 for P-256, raw Ed25519.
func (k COSEKey) Verify(msg, sig []byte) bool {
	switch {
	case k.P256 != nil:
		h := sha256.Sum256(msg)
		return ecdsa.VerifyASN1(k.P256, h[:], sig)
	case k.Ed25519 != nil:
		return ed25519.Verify(k.Ed25519, msg, sig)
	}
	return false
}

// ParseCOSEKey reads a base64url COSE key as the vault does: ES256 (kty 2,
// alg -7, crv 1) or EdDSA (kty 1, alg -8, crv 6), nothing else, no trailing
// bytes.
func ParseCOSEKey(b64 string) (COSEKey, error) {
	b, err := b64u(b64)
	if err != nil {
		return COSEKey{}, errors.New("public_key is not base64url")
	}
	k, n, err := ParseCOSEKeyBytes(b)
	if err != nil {
		return COSEKey{}, err
	}
	if n != len(b) {
		return COSEKey{}, errors.New("COSE key has trailing bytes")
	}
	return k, nil
}

// ParseCOSEKeyBytes reads a COSE key at the start of b and returns it with the
// number of bytes it took (a key inside attested credential data is followed
// by extensions).
func ParseCOSEKeyBytes(b []byte) (COSEKey, int, error) {
	r := cbor{b: b}
	n, err := r.mapLen()
	if err != nil {
		return COSEKey{}, 0, err
	}
	var kty, alg, crv *int64
	var x, y []byte
	for i := uint64(0); i < n; i++ {
		k, err := r.int()
		if err != nil {
			return COSEKey{}, 0, err
		}
		switch k {
		case 1, 3, -1:
			v, err := r.int()
			if err != nil {
				return COSEKey{}, 0, err
			}
			switch k {
			case 1:
				kty = &v
			case 3:
				alg = &v
			default:
				crv = &v
			}
		case -2:
			if x, err = r.bytes(); err != nil {
				return COSEKey{}, 0, err
			}
		case -3:
			if y, err = r.bytes(); err != nil {
				return COSEKey{}, 0, err
			}
		default:
			if err := r.skip(); err != nil {
				return COSEKey{}, 0, err
			}
		}
	}
	is := func(p *int64, v int64) bool { return p != nil && *p == v }
	switch {
	case is(kty, 2) && is(alg, -7) && is(crv, 1):
		if len(x) != 32 || len(y) != 32 {
			return COSEKey{}, 0, errors.New("COSE P-256 coordinates are not 32 bytes")
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
			return COSEKey{}, 0, errors.New("COSE P-256 point is not on the curve")
		}
		return COSEKey{P256: pub}, r.i, nil
	case is(kty, 1) && is(alg, -8) && is(crv, 6):
		if len(x) != 32 {
			return COSEKey{}, 0, errors.New("COSE Ed25519 key is not 32 bytes")
		}
		return COSEKey{Ed25519: ed25519.PublicKey(x)}, r.i, nil
	}
	return COSEKey{}, 0, errors.New("COSE key is not ES256 (P-256) or EdDSA (Ed25519)")
}

// cbor is just enough CBOR for a COSE key: definite-length maps, integers,
// byte and text strings, and skipping other values of those kinds.
type cbor struct {
	b []byte
	i int
}

func (r *cbor) head() (major byte, arg uint64, err error) {
	if r.i >= len(r.b) {
		return 0, 0, errors.New("COSE key: truncated")
	}
	c := r.b[r.i]
	r.i++
	major, info := c>>5, c&0x1f
	switch {
	case info < 24:
		return major, uint64(info), nil
	case info <= 27:
		n := 1 << (info - 24)
		if r.i+n > len(r.b) {
			return 0, 0, errors.New("COSE key: truncated")
		}
		for _, x := range r.b[r.i : r.i+n] {
			arg = arg<<8 | uint64(x)
		}
		r.i += n
		return major, arg, nil
	}
	return 0, 0, errors.New("COSE key: indefinite or reserved length")
}

func (r *cbor) mapLen() (uint64, error) {
	m, n, err := r.head()
	if err != nil {
		return 0, err
	}
	if m != 5 || n > 32 {
		return 0, errors.New("COSE key is not a small map")
	}
	return n, nil
}

func (r *cbor) int() (int64, error) {
	m, n, err := r.head()
	if err != nil {
		return 0, err
	}
	if n > 1<<62 {
		return 0, errors.New("COSE key: integer out of range")
	}
	switch m {
	case 0:
		return int64(n), nil
	case 1:
		return -1 - int64(n), nil
	}
	return 0, errors.New("COSE key: expected an integer")
}

func (r *cbor) bytes() ([]byte, error) {
	m, n, err := r.head()
	if err != nil {
		return nil, err
	}
	if m != 2 || n > uint64(len(r.b)-r.i) {
		return nil, errors.New("COSE key: expected a byte string")
	}
	out := r.b[r.i : r.i+int(n)]
	r.i += int(n)
	return out, nil
}

func (r *cbor) skip() error {
	m, n, err := r.head()
	if err != nil {
		return err
	}
	switch m {
	case 0, 1:
		return nil
	case 2, 3:
		if n > uint64(len(r.b)-r.i) {
			return errors.New("COSE key: truncated")
		}
		r.i += int(n)
		return nil
	}
	return fmt.Errorf("COSE key: unexpected CBOR major type %d", m)
}

func b64u(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}
