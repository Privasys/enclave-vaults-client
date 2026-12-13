// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

// Approval binding v2.
//
// An approval names the constellation it is for: the member ids of its vaults,
// each the hash of a key that vault generated itself. A vault refuses an
// approval whose member set does not contain its own id, so an approval made
// for one constellation (dev, say) cannot be spent on another (production).
//
// Every form here is UTF-8 text, lines joined by "\n", no trailing newline. A
// missing value is "-". A value containing "\n" is refused. Sets are sorted
// ascending by byte value. The vault rebuilds the text from its own state and
// the request's content; it never takes a digest from a request.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	bindingV2Domain     = "privasys-vault-approval/v2"
	memberIDDomain      = "privasys-vault-member-v1\n"
	vaultIdentityDomain = "privasys-vault-identity-v1"

	// BindingMaxTTLSeconds is the furthest ahead a binding's exp may be.
	BindingMaxTTLSeconds = 600
	// DeleteAfterMaxTTLSeconds is the exception for delete_after, which is
	// held until a migration or upgrade has finished.
	DeleteAfterMaxTTLSeconds = 86400
)

// MaxTTLSeconds is the furthest ahead an approval for op may expire.
func (o BindingOp) MaxTTLSeconds() int64 {
	if o == BindDeleteAfter {
		return DeleteAfterMaxTTLSeconds
	}
	return BindingMaxTTLSeconds
}

// DeleteAfterTarget is the target of a delete_after: the old key may be
// deleted only after this successor, and (for a promote) only after that
// promote. successorTarget is the successor's promote target (its profile
// digest), or "" when the successor is created.
func DeleteAfterTarget(successorHandle, successorTarget string) (string, error) {
	if successorHandle == "" || strings.ContainsAny(successorHandle+successorTarget, "\n\r") {
		return "", errors.New("delete_after: a successor handle without line breaks is required")
	}
	sum := sha256.Sum256([]byte("privasys-delete-after-v1\n" + successorHandle + "\n" + orDash(successorTarget)))
	return hex.EncodeToString(sum[:]), nil
}

// ImplicitBillingID is the billing id of a vault that has no billing
// configuration: hex SHA-256 of "privasys-billing-implicit-v0\n" iss
// "\n" aud, from the vault's one issuer and audience.
func ImplicitBillingID(issuer, audience string) string {
	sum := sha256.Sum256([]byte("privasys-billing-implicit-v0\n" + issuer + "\n" + audience))
	return hex.EncodeToString(sum[:])
}

// BindingOp is the operation a v2 binding approves.
type BindingOp string

const (
	BindCreate          BindingOp = "create"
	BindPromote         BindingOp = "promote"
	BindExport          BindingOp = "export"
	BindExportAssembled BindingOp = "export_assembled"
	BindIssuerCreate    BindingOp = "issuer_create"
	BindIssuerUpdate    BindingOp = "issuer_update"
	BindIssuerDelete    BindingOp = "issuer_delete"
	BindUpdatePolicy    BindingOp = "update_policy"
	// BindUpdatePolicyFrom is update_policy that also binds the policy it
	// replaces, so an approval shown one policy cannot replace another. Used
	// only when every member lists CapabilityUpdatePolicyFrom.
	BindUpdatePolicyFrom BindingOp = "update_policy_from"
	BindDelete           BindingOp = "delete"
	BindReshare          BindingOp = "reshare"
	// BindDeleteAfter deletes the old key of a migration or upgrade, approved
	// in the same tap as its successor's promote or creation (DeleteAfterTarget).
	BindDeleteAfter BindingOp = "delete_after"
	// BindRetireTee removes one enclave (an older release) from an anchor or
	// an F5 derivation key; target: ProfileBindingDigest of the retired profile.
	BindRetireTee BindingOp = "retire_tee"
)

func (o BindingOp) valid() bool {
	switch o {
	case BindCreate, BindPromote, BindExport, BindExportAssembled, BindIssuerCreate,
		BindIssuerUpdate, BindIssuerDelete, BindUpdatePolicy, BindDelete, BindReshare,
		BindDeleteAfter, BindUpdatePolicyFrom, BindRetireTee:
		return true
	}
	return false
}

// MemberID is a vault's id in a constellation: hex SHA-256 of
// "privasys-vault-member-v1\n" followed by the SEC1 uncompressed public key of
// the member key it generated in its enclave.
func MemberID(memberPubSEC1 []byte) (string, error) {
	if len(memberPubSEC1) != 65 || memberPubSEC1[0] != 0x04 {
		return "", errors.New("member key: not a SEC1 uncompressed P-256 point")
	}
	h := sha256.New()
	h.Write([]byte(memberIDDomain))
	h.Write(memberPubSEC1)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// IdentityReportData is the report data of a vault's identity quote:
// SHA-256 of "privasys-vault-identity-v1\n" member_id "\n" billing_id.
func IdentityReportData(memberID, billingID string) [32]byte {
	return sha256.Sum256([]byte(vaultIdentityDomain + "\n" + memberID + "\n" + billingID))
}

// BindingV2 is the operation an approval authorises, on the vaults it names.
type BindingV2 struct {
	Members       []string  // member ids, hex; sorted when the text is built
	Op            BindingOp //
	Handle        string    // key handle, or the issuer_id for issuer ops
	Target        string    // computed per op; "" is written as "-"
	PolicyVersion uint64    // the version the operation replaces; 0 for create
	Approver      string    // holder_id, or "oidc:<issuer index>:<sub>"
	HolderHead    string    // hex; "" (issuer approvals) is written as "-"
	Nonce         string    // 16 random bytes, b64u
	Exp           int64     // unix seconds
}

// OidcApprover is the approver line of an issuer approval.
func OidcApprover(issuerIndex uint32, sub string) string {
	return "oidc:" + strconv.FormatUint(uint64(issuerIndex), 10) + ":" + sub
}

// Text is the binding's canonical text: what a phone signs, and what an issuer
// approval's vault_op hashes.
func (b BindingV2) Text() (string, error) {
	if len(b.Members) == 0 {
		return "", errors.New("binding: no members")
	}
	members := append([]string(nil), b.Members...)
	sort.Strings(members)
	for i, m := range members {
		if len(m) != 64 || strings.ToLower(m) != m {
			return "", fmt.Errorf("binding: member %q is not a lowercase hex member id", m)
		}
		if _, err := hex.DecodeString(m); err != nil {
			return "", fmt.Errorf("binding: member %q is not a lowercase hex member id", m)
		}
		if i > 0 && members[i-1] == m {
			return "", fmt.Errorf("binding: member %s is listed twice", m)
		}
	}
	if !b.Op.valid() {
		return "", fmt.Errorf("binding: unknown operation %q", b.Op)
	}
	if b.Handle == "" || b.Approver == "" || b.Nonce == "" {
		return "", errors.New("binding: handle, approver and nonce are required")
	}
	if b.Exp <= 0 {
		return "", errors.New("binding: no expiry")
	}
	lines := make([]string, 0, 10+len(members))
	lines = append(lines, bindingV2Domain, strconv.Itoa(len(members)))
	lines = append(lines, members...)
	lines = append(lines,
		string(b.Op), b.Handle, orDash(b.Target),
		strconv.FormatUint(b.PolicyVersion, 10),
		b.Approver, orDash(b.HolderHead), b.Nonce,
		strconv.FormatInt(b.Exp, 10))
	for _, l := range lines {
		if strings.ContainsAny(l, "\n\r") {
			return "", errors.New("binding: a value contains a line break")
		}
	}
	return strings.Join(lines, "\n"), nil
}

// VaultOp is b64u(SHA-256(text)): the vault_op claim of an issuer approval,
// and an entry digest in a batch.
func (b BindingV2) VaultOp() (string, error) {
	t, err := b.Text()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(t))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// ===========================================================================
//  Policy digest: PD(policy) = hex SHA-256 of the policy's JCS form (RFC 8785)
// ===========================================================================

// PolicyDigestJSON is PD of a policy given as JSON. Policies hold no
// fractional numbers, so any number that is not an integer within ±2^53 is
// refused rather than given an encoding the other implementations might not
// share.
// A policy's member names are also ASCII, as the vault requires.
func PolicyDigestJSON(policy []byte) (string, error) {
	v, err := parseStrictJSON(policy)
	if err != nil {
		return "", err
	}
	if err := asciiNames(v); err != nil {
		return "", err
	}
	var c bytes.Buffer
	if err := writeJCS(&c, v); err != nil {
		return "", err
	}
	sum := sha256.Sum256(c.Bytes())
	return hex.EncodeToString(sum[:]), nil
}

func asciiNames(v interface{}) error {
	switch t := v.(type) {
	case map[string]interface{}:
		for k, e := range t {
			for i := 0; i < len(k); i++ {
				if k[i] >= 0x80 {
					return fmt.Errorf("policy: member name %q is not ASCII", k)
				}
			}
			if err := asciiNames(e); err != nil {
				return err
			}
		}
	case []interface{}:
		for _, e := range t {
			if err := asciiNames(e); err != nil {
				return err
			}
		}
	}
	return nil
}

// PolicyDigest is PD of a policy as this client sends it.
func PolicyDigest(p KeyPolicy) (string, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return PolicyDigestJSON(raw)
}

// CanonicalJSON is the RFC 8785 form of a JSON document whose numbers are all
// integers within ±2^53.
func CanonicalJSON(doc []byte) ([]byte, error) {
	v, err := parseStrictJSON(doc)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := writeJCS(&out, v); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// parseStrictJSON reads exactly one JSON value, with nothing after it but
// whitespace.
func parseStrictJSON(doc []byte) (interface{}, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	v, err := readJSONValue(dec)
	if err != nil {
		return nil, fmt.Errorf("canonical json: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("canonical json: trailing data")
	}
	return v, nil
}

// readJSONValue decodes one value and refuses an object that names a member
// twice: decoders disagree on which copy wins, so such a document could mean
// one thing to the approver and another to the vault.
func readJSONValue(dec *json.Decoder) (interface{}, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := map[string]interface{}{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				k, ok := kt.(string)
				if !ok {
					return nil, errors.New("object key is not a string")
				}
				if _, dup := obj[k]; dup {
					return nil, fmt.Errorf("member %q appears twice", k)
				}
				v, err := readJSONValue(dec)
				if err != nil {
					return nil, err
				}
				obj[k] = v
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return obj, nil
		case '[':
			arr := []interface{}{}
			for dec.More() {
				v, err := readJSONValue(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return arr, nil
		}
		return nil, fmt.Errorf("unexpected %v", t)
	default:
		return tok, nil
	}
}

func writeJCS(w *bytes.Buffer, v interface{}) error {
	switch t := v.(type) {
	case nil:
		w.WriteString("null")
	case bool:
		if t {
			w.WriteString("true")
		} else {
			w.WriteString("false")
		}
	case json.Number:
		n, err := jcsInteger(string(t))
		if err != nil {
			return err
		}
		w.WriteString(n)
	case string:
		return writeJCSString(w, t)
	case []interface{}:
		w.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				w.WriteByte(',')
			}
			if err := writeJCS(w, e); err != nil {
				return err
			}
		}
		w.WriteByte(']')
	case map[string]interface{}:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		// RFC 8785 §3.2.3: members sorted by their names as UTF-16 code units.
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		w.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				w.WriteByte(',')
			}
			if err := writeJCSString(w, k); err != nil {
				return err
			}
			w.WriteByte(':')
			if err := writeJCS(w, t[k]); err != nil {
				return err
			}
		}
		w.WriteByte('}')
	default:
		return fmt.Errorf("canonical json: unexpected %T", v)
	}
	return nil
}

// jcsInteger accepts the integers ES6 serialises exactly, and writes them as
// it does: no exponent, no fraction, no "-0".
var maxExactInt = new(big.Int).Lsh(big.NewInt(1), 53)

func jcsInteger(s string) (string, error) {
	// Parsed exactly: a float parse would round 2^53+1 to 2^53 and digest a
	// number nobody wrote.
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		return "", fmt.Errorf("canonical json: number %s is not readable", s)
	}
	if !r.IsInt() || new(big.Int).Abs(r.Num()).Cmp(maxExactInt) > 0 {
		return "", fmt.Errorf("canonical json: number %s is not an integer within 2^53", s)
	}
	return r.Num().String(), nil
}

// writeJCSString escapes as ES6 JSON.stringify does: '"', '\\' and the
// control characters only; everything else is written as UTF-8.
func writeJCSString(w *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("canonical json: a string is not valid UTF-8")
	}
	// Go decodes a lone surrogate escape (\ud800) as U+FFFD where serde
	// refuses it, so U+FFFD is refused: the two never digest different text.
	if strings.ContainsRune(s, utf8.RuneError) {
		return errors.New("canonical json: a string holds U+FFFD or a lone surrogate")
	}
	w.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			w.WriteString(`\"`)
		case '\\':
			w.WriteString(`\\`)
		case '\b':
			w.WriteString(`\b`)
		case '\f':
			w.WriteString(`\f`)
		case '\n':
			w.WriteString(`\n`)
		case '\r':
			w.WriteString(`\r`)
		case '\t':
			w.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(w, `\u%04x`, r)
			} else {
				w.WriteRune(r)
			}
		}
	}
	w.WriteByte('"')
	return nil
}

func utf16Less(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

// ===========================================================================
//  A vault's identity
// ===========================================================================

// VaultIdentity is what GetVaultIdentity returns: the vault's member key, its
// billing configuration, and an SGX quote binding the two.
type VaultIdentity struct {
	MemberID        string `json:"member_id"`
	MemberPublicKey string `json:"member_public_key"` // hex, SEC1 uncompressed
	BillingID       string `json:"billing_id"`
	MRENCLAVE       string `json:"mrenclave"` // hex
	QuoteB64        string `json:"quote_b64"` // base64url, no padding
	// Capabilities are the features this vault build enforces (for example
	// CapabilityGenerations). The quote does not cover them: they are to be
	// believed only as read over the vault's own pinned connection.
	Capabilities []string `json:"capabilities,omitempty"`
}

// Has says whether the vault advertises capability.
func (id VaultIdentity) Has(capability string) bool {
	for _, c := range id.Capabilities {
		if c == capability {
			return true
		}
	}
	return false
}

// Offsets in an SGX DCAP quote, version 3 or 4: a 48-byte header (version in
// bytes 0-1, little-endian; TEE type in bytes 4-7, 0 for SGX), then the report
// body, whose MRENCLAVE is at 64 and report data at 320. A v5 quote inserts a
// body descriptor and a TDX quote has another body, so both are refused.
const (
	sgxQuoteMrEnclave  = 48 + 64
	sgxQuoteReportData = 48 + 320
)

// CheckConsistent checks the identity agrees with itself: member_id is the hash
// of the member key, and the quote is an SGX v3/v4 quote whose report data
// commits to that member id and billing id and whose MRENCLAVE is the one
// stated.
//
// It AUTHENTICATES NOTHING. It does not verify the quote's signature chain, and
// anyone can build an identity that passes. An identity is trustworthy only as
// GetVaultIdentity obtains it, or once its quote is verified (as the wallet
// does, against the published vault releases).
func (id VaultIdentity) CheckConsistent() error {
	pub, err := hex.DecodeString(id.MemberPublicKey)
	if err != nil {
		return errors.New("vault identity: the member key is not hex")
	}
	want, err := MemberID(pub)
	if err != nil {
		return fmt.Errorf("vault identity: %w", err)
	}
	if id.MemberID != want {
		return errors.New("vault identity: member_id is not the hash of the member key")
	}
	quote, err := base64.RawURLEncoding.DecodeString(id.QuoteB64)
	if err != nil {
		return errors.New("vault identity: the quote is not base64url")
	}
	if len(quote) < sgxQuoteReportData+64 {
		return errors.New("vault identity: the quote is too short")
	}
	if v := binary.LittleEndian.Uint16(quote[0:2]); v != 3 && v != 4 {
		return fmt.Errorf("vault identity: quote version %d is not an SGX v3 or v4 quote", v)
	}
	if tee := binary.LittleEndian.Uint32(quote[4:8]); tee != 0 {
		return errors.New("vault identity: the quote is not an SGX quote")
	}
	rd := IdentityReportData(id.MemberID, id.BillingID)
	if !bytes.Equal(quote[sgxQuoteReportData:sgxQuoteReportData+32], rd[:]) {
		return errors.New("vault identity: the quote does not carry this member id and billing id")
	}
	if hex.EncodeToString(quote[sgxQuoteMrEnclave:sgxQuoteMrEnclave+32]) != strings.ToLower(id.MRENCLAVE) {
		return errors.New("vault identity: the quote is from another MRENCLAVE")
	}
	return nil
}

// GetVaultIdentity reads the vault's identity. Unauthenticated at the vault.
//
// The member id may be trusted only because the answer came over this client's
// RA-TLS connection, and only when that connection's verification pinned an
// expected MRENCLAVE (DialOptions.VaultPolicy): the identity must then state
// that MRENCLAVE. Without a pinned MRENCLAVE the identity may come from any SGX
// enclave, so it is refused. A wrong member set cannot forge an approval (each
// vault refuses one that does not name it), but it widens where an approval
// is valid, which is the separation the member set exists for.
func (c *Client) GetVaultIdentity(ctx context.Context) (VaultIdentity, error) {
	pinned := []byte(nil)
	if c.opts.VaultPolicy != nil {
		pinned = c.opts.VaultPolicy.MRENCLAVE
	}
	if len(pinned) != 32 {
		return VaultIdentity{}, errors.New("vault identity: the connection does not pin an MRENCLAVE, so the vault's identity cannot be trusted")
	}
	resp, err := c.call(ctx, vaultRequest{GetVaultIdentity: true})
	if err != nil {
		return VaultIdentity{}, err
	}
	id := resp.VaultIdentity
	if id == nil {
		return VaultIdentity{}, ErrUnexpectedResponse
	}
	if err := id.CheckConsistent(); err != nil {
		return VaultIdentity{}, err
	}
	if strings.ToLower(id.MRENCLAVE) != hex.EncodeToString(pinned) {
		return VaultIdentity{}, errors.New("vault identity: the identity names another MRENCLAVE than the attested connection")
	}
	return *id, nil
}

// bindingMembers is the "binding" a request carries for a binding v2
// approval: the sorted member set the vault rebuilds the text from.
type bindingMembers struct {
	Members []string `json:"members"`
	// ReplacedPD is PD(current policy) on an update_policy_from.
	ReplacedPD string `json:"replaced_pd,omitempty"`
	// Approvals are the proofs for an Approvals condition (wire formats
	// §13.3), from WithApprovals.
	Approvals []ApprovalEntry `json:"approvals,omitempty"`
	// Enrolments prove that credentials a rules change pins are held (wire
	// formats §15.5), from WithEnrolments.
	Enrolments []Enrolment `json:"enrolments,omitempty"`
}

func (c *Client) bindingMembers() *bindingMembers {
	if len(c.opts.BindingMembers) == 0 {
		return nil
	}
	m := append([]string(nil), c.opts.BindingMembers...)
	sort.Strings(m)
	return &bindingMembers{Members: m}
}

// CapabilityUpdatePolicyFrom is advertised by a vault that accepts
// update_policy_from: a policy update approval that also binds the policy it
// replaces.
const CapabilityUpdatePolicyFrom = "update-policy-from-v1"

// CapabilityBindingV2Always is listed by a vault build that has no binding v1
// and reads every step-up as binding v2: every approval for a key it holds is
// a v2 approval, whatever the key's rules say.
const CapabilityBindingV2Always = "binding-v2-always-v1"

// UpdatePolicyFromTarget is the target of an update_policy_from: hex
// H("privasys-update-policy-from-v1\n" PD(current) "\n" PD(new)). PD(current)
// is the digest of the policy as GetPolicyRaw returns it, the same on every
// member.
func UpdatePolicyFromTarget(currentPD, newPD string) (string, error) {
	if !isLowerHex64(currentPD) || !isLowerHex64(newPD) {
		return "", errors.New("update_policy_from: both policy digests must be 64 lowercase hex digits")
	}
	sum := sha256.Sum256([]byte("privasys-update-policy-from-v1\n" + currentPD + "\n" + newPD))
	return hex.EncodeToString(sum[:]), nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}
