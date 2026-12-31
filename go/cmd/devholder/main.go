// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

// Command devholder is a software stand-in for a wallet's pinned holder, for
// DEVELOPMENT ONLY: it lets the vault's holder support (wire formats §13) be
// tested before a wallet holds an approval key. Its keys are ordinary files,
// not secure hardware, so a holder it creates protects nothing; never use one
// on a key that matters. It accepts the vaults of the Privasys test platform.
//
//	devholder init -state FILE
//	    a root key (Ed25519) and one phone (P-256 approval and receive keys),
//	    and the signed genesis statement. Prints the holder id.
//	devholder put -state FILE -members host:port,... -mrenclave HEX
//	    delivers the record to every member (PutHolderStatements).
//	devholder delete -state FILE -members host:port,... -mrenclave HEX -handle H [-slot N]
//	    deletes a key whose delete rule requires this holder (manager slot N,
//	    default 0): signs the phone approval over the delete's binding v2 text
//	    and sends it with the owner's bearer.
//
// Like vaultprobe it holds no sign-in code: the bearers are read from standard
// input, one per line (the owner's bearer for the vault audience, then one for
// the attestation server), and kept in memory only.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	ratls "enclave-os-mini/clients/go/ratls"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// state is the holder's keys and record, as a file only this user may read.
type state struct {
	HolderID   string                  `json:"holder_id"`
	RootSeed   string                  `json:"root_seed_b64"`
	PhoneKey   string                  `json:"phone_approval_pkcs8_b64"`
	DeviceID   string                  `json:"device_id"`
	Head       string                  `json:"head"`
	Statements []vault.SignedStatement `json:"statements"`
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	stateFile := fs.String("state", "", "the holder's state file (keys and record)")
	members := fs.String("members", "", "comma-separated vault endpoints (host:port)")
	mre := fs.String("mrenclave", "", "expected vault MRENCLAVE (hex)")
	attURL := fs.String("attestation-server", "https://as.privasys.org/verify", "quote verification endpoint")
	tcb := fs.String("tcb", "ConfigurationAndSWHardeningNeeded", "comma-separated acceptable TCB statuses")
	handle := fs.String("handle", "", "the key to delete")
	slot := fs.Uint("slot", 0, "the manager slot holding this holder in the key's policy")
	_ = fs.Parse(os.Args[2:])
	if *stateFile == "" {
		fail(errors.New("-state is required"))
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = initHolder(*stateFile)
	case "put":
		err = withVaults(*members, *mre, *attURL, *tcb, func(ctx context.Context, cs []conn, st *state, _ string) error {
			for _, c := range cs {
				r, err := c.c.PutHolderStatements(ctx, st.HolderID, st.Statements)
				if err != nil {
					return fmt.Errorf("%s: %w", c.ep, err)
				}
				fmt.Printf("%s: head %s, %d statements\n", c.ep, r.Head, len(r.Statements))
			}
			return nil
		}, *stateFile)
	case "delete":
		if *handle == "" {
			fail(errors.New("-handle is required"))
		}
		err = withVaults(*members, *mre, *attURL, *tcb, func(ctx context.Context, cs []conn, st *state, _ string) error {
			return deleteWithApproval(ctx, cs, st, *handle, uint32(*slot))
		}, *stateFile)
	default:
		usage()
	}
	if err != nil {
		fail(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: devholder init|put|delete -state FILE [...] (see the package doc)")
	os.Exit(2)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "devholder:", err)
	os.Exit(1)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func initHolder(path string) error {
	if _, err := os.Stat(path); err == nil {
		return errors.New("the state file exists already")
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return err
	}
	root := ed25519.NewKeyFromSeed(seed)
	rootPub := root.Public().(ed25519.PublicKey)
	approval, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	receive, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	apub := sec1(&approval.PublicKey)
	deviceID, err := vault.DeviceID(apub)
	if err != nil {
		return err
	}
	holderID, err := vault.HolderID(rootPub)
	if err != nil {
		return err
	}
	text := strings.Join([]string{
		"privasys-holder-statement/v1", holderID, "0", "-", "genesis", "0", "root",
		hex.EncodeToString(rootPub), "1",
		deviceID + " " + hex.EncodeToString(apub) + " " + hex.EncodeToString(sec1(&receive.PublicKey)) + " -",
		fmt.Sprint(time.Now().Unix()),
	}, "\n")
	pk, err := x509.MarshalPKCS8PrivateKey(approval)
	if err != nil {
		return err
	}
	st := state{
		HolderID: holderID, RootSeed: b64(seed), PhoneKey: b64(pk), DeviceID: deviceID,
		Head:       vault.StatementHash(text),
		Statements: []vault.SignedStatement{{Text: text, Signature: b64(ed25519.Sign(root, []byte(text)))}},
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return err
	}
	fmt.Printf("holder_id %s\ndevice_id %s\nhead %s\n", holderID, deviceID, st.Head)
	return nil
}

func sec1(p *ecdsa.PublicKey) []byte {
	return elliptic.Marshal(elliptic.P256(), p.X, p.Y) //nolint:staticcheck // SEC1 uncompressed is the wire form
}

type conn struct {
	ep string
	c  *vault.Client
	id string
}

// withVaults reads the state and the two bearers, dials every member with a
// pinned MRENCLAVE, reads each member's id over its own connection, and
// redials with the member set so gated requests can name it.
func withVaults(members, mre, attURL, tcb string, f func(context.Context, []conn, *state, string) error, path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	m, err := hex.DecodeString(mre)
	if err != nil || len(m) != 32 {
		return errors.New("-mrenclave must be 64 hex digits")
	}
	eps := split(members)
	if len(eps) == 0 {
		return errors.New("-members is required")
	}
	in := bufio.NewReader(os.Stdin)
	owner, _ := in.ReadString('\n')
	att, _ := in.ReadString('\n')
	owner, att = strings.TrimSpace(owner), strings.TrimSpace(att)
	if owner == "" || att == "" {
		return errors.New("standard input must carry the owner's bearer, then the attestation-server bearer, one per line")
	}
	var statuses []ratls.TCBStatus
	for _, s := range split(tcb) {
		statuses = append(statuses, ratls.TCBStatus(s))
	}
	// The deployment's base servers always confirm the quote; attURL is added
	// (asked once if it is a base server, never sent the bearer otherwise).
	base, err := ratls.DeploymentBase(ratls.StaticToken(att))
	if err != nil {
		return err
	}
	qv := ratls.QuoteVerification{Base: base, AcceptableTCBStatuses: statuses}
	qv.AddExtra(ratls.AttestationServer{URL: attURL})
	policy := &ratls.VerificationPolicy{TEE: ratls.TeeTypeSGX, MRENCLAVE: m, QuoteVerification: qv}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var ids []string
	for _, ep := range eps {
		c, err := vault.Dial(ctx, vault.VaultRegistration{ID: ep, Endpoint: ep, Status: "dev"},
			vault.DialOptions{AuthToken: vault.StaticToken(owner), VaultPolicy: policy, AcceptDevelopmentFleet: true})
		if err != nil {
			return fmt.Errorf("%s: %w", ep, err)
		}
		id, err := c.GetVaultIdentity(ctx)
		c.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", ep, err)
		}
		ids = append(ids, id.MemberID)
	}
	var cs []conn
	for i, ep := range eps {
		c, err := vault.Dial(ctx, vault.VaultRegistration{ID: ep, Endpoint: ep, Status: "dev"},
			vault.DialOptions{AuthToken: vault.StaticToken(owner), VaultPolicy: policy, BindingMembers: ids, AcceptDevelopmentFleet: true})
		if err != nil {
			return fmt.Errorf("%s: %w", ep, err)
		}
		defer c.Close()
		cs = append(cs, conn{ep: ep, c: c, id: ids[i]})
	}
	return f(ctx, cs, &st, owner)
}

// deleteWithApproval signs one phone approval of the delete (op "delete",
// target "-", the key's current policy version) over the whole member set and
// sends it to every member.
func deleteWithApproval(ctx context.Context, cs []conn, st *state, handle string, slot uint32) error {
	_, version, err := cs[0].c.GetPolicyRaw(ctx, handle)
	if err != nil {
		return fmt.Errorf("read the key's policy version: %w", err)
	}
	der, err := base64.RawURLEncoding.DecodeString(st.PhoneKey)
	if err != nil {
		return err
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return err
	}
	phone, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return errors.New("the phone key is not ECDSA")
	}
	var members []string
	for _, c := range cs {
		members = append(members, c.id)
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	exp := time.Now().Add(5 * time.Minute).Unix()
	text, err := vault.BindingV2{Members: members, Op: vault.BindDelete, Handle: handle, Target: "-",
		PolicyVersion: uint64(version), Approver: st.HolderID, HolderHead: st.Head,
		Nonce: b64(nonce), Exp: exp}.Text()
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(text))
	sig, err := ecdsa.SignASN1(rand.Reader, phone, digest[:])
	if err != nil {
		return err
	}
	entry := vault.ApprovalEntry{Approver: vault.PrincipalRef{Manager: &slot}, Proof: vault.ApprovalProof{Holder: &vault.HolderProof{
		DeviceID: st.DeviceID, HolderHead: st.Head, Nonce: b64(nonce), Exp: exp, Signature: b64(sig),
		Statements: st.Statements,
	}}}
	actx := vault.WithApprovals(ctx, []vault.ApprovalEntry{entry})
	failed := false
	for _, c := range cs {
		if err := c.c.DeleteKey(actx, handle); err != nil {
			fmt.Printf("%s: refused: %v\n", c.ep, err)
			failed = true
			continue
		}
		fmt.Printf("%s: deleted\n", c.ep)
	}
	if failed {
		return errors.New("not every member deleted the key")
	}
	return nil
}

func split(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
