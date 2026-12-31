// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

// Command vaultprobe reads keys on EVERY member of a vault constellation, one
// member at a time, for an independent view of what each vault holds. It is
// read only, except for one optional check: -refuse sends one policy update
// the vaults must refuse.
//
// It holds no sign-in code and stores nothing. The two bearers are read from
// standard input, one per line, and kept in memory only:
//
//	line 1: the key owner's bearer for the vault audience
//	line 2: a bearer for the attestation server (quote verification)
//
// For example, with the installed CLI (which alone touches the sign-in store):
//
//	{ privasys --test auth print-access-token --audience privasys-platform-test
//	  privasys --test auth print-access-token --audience attestation-server
//	} | vaultprobe -mrenclave <hex> -members host:port,host:port -handle <h> [-handle <h>] [-refuse <h>]
//
// Per member and handle it prints GetKeyInfo (or the tombstone of a deleted
// key), the raw policy's version and SHA-256, and the audit log. With -rules it
// also prints the key's operation rules: each rule's ops, principal references
// and conditions, nothing else of the policy. With -refuse,
// it sends the named key's own policy with one default left out (the owner's
// empty required_roles: the same policy, not in the vault's stored form), as an
// update_policy_from naming the key's current policy, with NO approval, to
// each member, and checks that the vault refuses it before
// anything else and that the policy version is unchanged: a vault takes a
// policy update only in its stored form.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	ratls "enclave-os-mini/clients/go/ratls"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// notStoredForm starts the vault's refusal of a policy not sent in stored form.
const notStoredForm = "new_policy is not in the vault's stored form"

// showRules: print each key's operation rules (-rules). showTees: print the
// number of TEE principals with a SHA-256 per entry, and the SHA-256 of the
// operations block (-tees).
var showRules, showTees bool

// holderID: a holder whose record to read on each member (-holder).
var holderID string

type handles []string

func (h *handles) String() string     { return strings.Join(*h, ",") }
func (h *handles) Set(v string) error { *h = append(*h, v); return nil }

func main() {
	var (
		mre     = flag.String("mrenclave", "", "expected vault MRENCLAVE (hex)")
		members = flag.String("members", "", "comma-separated vault endpoints (host:port)")
		attURL  = flag.String("attestation-server", "https://as.privasys.org/verify", "quote verification endpoint")
		tcb     = flag.String("tcb", "ConfigurationAndSWHardeningNeeded", "comma-separated acceptable TCB statuses")
		refuse  = flag.String("refuse", "", "run the stored-form refusal check on this handle")
		holder  = flag.String("holder", "", "also read this holder_id's record on each member: head and statement count")
		rules   = flag.Bool("rules", false, "also print each key's operation rules (ops, principal references, conditions)")
		tees    = flag.Bool("tees", false, "also print the number of TEE principals, a SHA-256 per entry and the SHA-256 of the operation rules (no measurements)")
		dev     = flag.Bool("accept-development-fleet", false, "also accept the vaults of the Privasys test platform (default: production only)")
		hs      handles
	)
	flag.Var(&hs, "handle", "a key handle to read (repeatable)")
	flag.Parse()
	showRules, showTees = *rules, *tees
	holderID = *holder
	if err := run(*mre, *members, *attURL, *tcb, *refuse, *dev, hs); err != nil {
		fmt.Fprintln(os.Stderr, "vaultprobe:", err)
		os.Exit(1)
	}
}

func run(mre, members, attURL, tcb, refuse string, dev bool, hs []string) error {
	m, err := hex.DecodeString(mre)
	if err != nil || len(m) != 32 {
		return errors.New("-mrenclave must be 64 hex digits")
	}
	eps := splitList(members)
	if len(eps) == 0 || (len(hs) == 0 && refuse == "" && holderID == "") {
		return errors.New("need -members and at least one -handle, -refuse or -holder")
	}
	owner, att, err := readBearers(bufio.NewReader(os.Stdin))
	if err != nil {
		return err
	}
	var statuses []ratls.TCBStatus
	for _, s := range splitList(tcb) {
		statuses = append(statuses, ratls.TCBStatus(s))
	}
	// The deployment's base servers always confirm the quote, with the
	// attestation-server bearer; -attestation-server adds one more (asked
	// once if it is a base server, and never sent the bearer otherwise).
	base, err := ratls.DeploymentBase(ratls.StaticToken(att))
	if err != nil {
		return err
	}
	qv := ratls.QuoteVerification{Base: base, AcceptableTCBStatuses: statuses}
	qv.AddExtra(ratls.AttestationServer{URL: attURL})
	policy := &ratls.VerificationPolicy{
		TEE:               ratls.TeeTypeSGX,
		MRENCLAVE:         m,
		QuoteVerification: qv,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	fmt.Println("vaultprobe at", time.Now().UTC().Format(time.RFC3339))
	if dev {
		fmt.Println("test platform accepted")
	}
	failed := false
	for _, ep := range eps {
		c, err := vault.Dial(ctx, vault.VaultRegistration{ID: ep, Endpoint: ep, Status: "probe"},
			vault.DialOptions{AuthToken: vault.StaticToken(owner), VaultPolicy: policy, AcceptDevelopmentFleet: dev})
		if err != nil {
			fmt.Printf("== %s: dial: %v\n", ep, err)
			failed = true
			continue
		}
		fmt.Printf("== %s\n", ep)
		for _, h := range hs {
			readKey(ctx, c, h)
		}
		if holderID != "" {
			readHolder(ctx, c, holderID)
		}
		if refuse != "" && !refusalCheck(ctx, c, ep, policy, owner, refuse, dev) {
			failed = true
		}
		c.Close()
	}
	if failed {
		return errors.New("one or more checks failed (see above)")
	}
	return nil
}

// readBearers reads the two bearers from r. They are never printed.
func readBearers(r *bufio.Reader) (owner, att string, err error) {
	read := func(what string) (string, error) {
		line, err := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			if err == nil {
				err = errors.New("empty line")
			}
			return "", fmt.Errorf("reading the %s bearer from stdin: %w", what, err)
		}
		return line, nil
	}
	if owner, err = read("owner"); err != nil {
		return "", "", err
	}
	if att, err = read("attestation-server"); err != nil {
		return "", "", err
	}
	return owner, att, nil
}

func readKey(ctx context.Context, c *vault.Client, h string) {
	fmt.Printf("  -- %s\n", h)
	ki, err := c.GetKeyInfo(ctx, h)
	var kd *vault.ErrKeyDeleted
	switch {
	case err == nil:
		fmt.Printf("     info: type=%s policy_version=%d created_at=%d expires_at=%d created_by_owner_approval=%v renewed_in_place_from=%q\n",
			ki.KeyType, ki.PolicyVersion, ki.CreatedAt, ki.ExpiresAt, ki.CreatedByOwnerApproval, ki.RenewedInPlaceFrom)
	case errors.As(err, &kd):
		t := kd.Tombstone
		fmt.Printf("     TOMBSTONE: op=%s deleted_at=%d successor=%s expires_at=%d key_type=%s\n",
			t.Op, t.DeletedAt, t.Successor, t.ExpiresAt, t.KeyType)
	default:
		fmt.Printf("     info: %v\n", err)
	}
	if raw, ver, err := c.GetPolicyRaw(ctx, h); err != nil {
		fmt.Printf("     policy: %v\n", err)
	} else {
		sum := sha256.Sum256(raw)
		fmt.Printf("     policy: version=%d sha256=%s\n", ver, hex.EncodeToString(sum[:]))
		if showTees {
			tees, opsSum, err := teesSummary(raw)
			if err != nil {
				fmt.Printf("     tees: %v\n", err)
			} else {
				fmt.Printf("     tees: %d; operations sha256=%s\n", len(tees), opsSum)
				for i, s := range tees {
					fmt.Printf("     tee %d: sha256=%s\n", i, s)
				}
			}
		}
		if showRules {
			lines, err := ruleLines(raw)
			if err != nil {
				fmt.Printf("     rules: %v\n", err)
			}
			for i, l := range lines {
				fmt.Printf("     rule %d: %s\n", i, l)
			}
		}
	}
	entries, _, err := c.ReadAuditLog(ctx, h, 0, 1024)
	if err != nil {
		fmt.Printf("     audit: %v\n", err)
		return
	}
	for _, e := range entries {
		fmt.Printf("     audit %3d %s %-22s %-7v %s | %s\n", e.Seq,
			time.Unix(int64(e.Ts), 0).UTC().Format(time.RFC3339), e.Op, e.Decision, e.Caller, e.Reason)
	}
}

// refusalCheck sends the key's own policy, not in stored form, with no
// approval, as an update_policy_from naming the key's current policy, and
// reports whether the vault refused it as not in its stored form and left the
// policy unchanged. A key whose rules do not allow the check fails it: nothing
// is sent, and the run fails. The request goes over a second connection to the
// same member, whose binding names that member as the attested connection
// states it (the vault refuses a policy update without a binding).
func refusalCheck(ctx context.Context, c *vault.Client, ep string, policy *ratls.VerificationPolicy, owner, h string, dev bool) bool {
	fmt.Printf("  -- refusal check on %s\n", h)
	raw, before, err := c.GetPolicyRaw(ctx, h)
	if err != nil {
		fmt.Printf("     FAIL: read policy: %v\n", err)
		return false
	}
	terse, err := terseVariant(raw)
	if err != nil {
		fmt.Printf("     FAIL (nothing sent): %v\n", err)
		return false
	}
	pd, err := vault.PolicyDigestJSON(raw)
	if err != nil {
		fmt.Printf("     FAIL (nothing sent): policy digest: %v\n", err)
		return false
	}
	id, err := c.GetVaultIdentity(ctx)
	if err != nil {
		fmt.Printf("     FAIL (nothing sent): vault identity: %v\n", err)
		return false
	}
	uc, err := vault.Dial(ctx, vault.VaultRegistration{ID: ep, Endpoint: ep, Status: "probe"},
		vault.DialOptions{AuthToken: vault.StaticToken(owner), VaultPolicy: policy, BindingMembers: []string{id.MemberID}, AcceptDevelopmentFleet: dev})
	if err != nil {
		fmt.Printf("     FAIL (nothing sent): dial: %v\n", err)
		return false
	}
	_, uerr := uc.UpdatePolicyRawFrom(ctx, h, terse, pd)
	uc.Close()
	_, after, rerr := c.GetPolicyRaw(ctx, h)
	ok := uerr != nil && strings.Contains(uerr.Error(), notStoredForm) && rerr == nil && after == before
	verdict := "FAIL"
	if ok {
		verdict = "PASS"
	}
	fmt.Printf("     %s: answer=%v; policy_version %d -> %d\n", verdict, uerr, before, after)
	return ok
}

// readHolder prints one member's record for a holder: the head of its winning
// line and how many statements it keeps. Statements name phones' public keys
// only, so nothing secret is printed.
func readHolder(ctx context.Context, c *vault.Client, id string) {
	r, err := c.GetHolderRecord(ctx, id)
	if err != nil {
		fmt.Printf("  holder %s: %v\n", id, err)
		return
	}
	head := r.Head
	if head == "" {
		head = "- (no genesis)"
	}
	fmt.Printf("  holder %s: head %s, %d statements\n", id, head, len(r.Statements))
}
