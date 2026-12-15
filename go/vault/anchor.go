// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

// Anchor keys: a version and a 32-byte hash that one app's enclave advances
// by compare-and-set, kept whole on every member of a vault group. The
// vault's side is enclave-os-mini crates/enclave-os-vault anchor.rs.
//
// A read counts only members that answer synced: every member starts each
// run unsynced, and becomes synced when the anchor's enclave advances it from
// its exact state or syncs it up to a quorum's state (never backwards). With
// R + W > N, every read quorum overlaps the last write quorum.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
)

// Anchor key type and operations.
const (
	Anchor          KeyType   = "Anchor"
	OpReadAnchor    Operation = "ReadAnchor"
	OpAdvanceAnchor Operation = "AdvanceAnchor"
	OpSyncAnchor    Operation = "SyncAnchor"
)

var (
	// ErrAnchorConflict: members at the highest version disagree on the
	// hash. Fail closed: the anchor's state is not known.
	ErrAnchorConflict = errors.New("anchor: members disagree at the highest version")
	// ErrAnchorMismatch: the quorum holds another state than the advance
	// started from (a lost race or divergence). Load again and decide.
	ErrAnchorMismatch = errors.New("anchor: the stored state is not the one advanced from")
	// ErrAnchorUnsynced: fewer than R members answer synced (for example
	// after every member restarted). Fail closed until a repair.
	ErrAnchorUnsynced = errors.New("anchor: too few synced members to read")
	// ErrAnchorQuorum: too few members accepted a write; retry with the same
	// values, which converges.
	ErrAnchorQuorum = errors.New("anchor: too few members accepted")
	// ErrAnchorRepairStale: members hold a newer state than the repair
	// offered: the reference it came from is behind the vaults.
	ErrAnchorRepairStale = errors.New("anchor: members hold a newer state than the repair")
)

// AnchorState is an anchor's version and hash.
type AnchorState struct {
	Version uint64
	Hash    [32]byte
}

// AnchorRefusedError is a member's refusal on the anchor's state, with the
// state that member holds. Code is "anchor_mismatch", "anchor_conflict",
// "anchor_stale_sync" or "anchor_unsynced".
type AnchorRefusedError struct {
	Code  string
	State AnchorState
}

func (e *AnchorRefusedError) Error() string {
	return fmt.Sprintf("vault refused (%s) at version %d", e.Code, e.State.Version)
}

// AnchorGenesisMaterial is the material an Anchor is created with: version 0
// and a zero hash.
func AnchorGenesisMaterial() []byte { return make([]byte, 40) }

// NewAnchorPolicy is the only policy shape a vault accepts for an Anchor:
// the enclave tee (and any release of it the owner later promotes) holds the
// three anchor operations; with ownerPromote,
// the owner may promote a new measurement of that enclave behind a WebAuthn
// step-up; nothing else for anyone; Operations, Mutability and Owner
// immutable, and no person may change any field.
func NewAnchorPolicy(owner Principal, tee AttestationProfile, ownerPromote bool) KeyPolicy {
	ops := []OperationRule{{
		Ops:        []Operation{OpReadAnchor, OpAdvanceAnchor, OpSyncAnchor},
		Principals: []PrincipalRef{RefAnyTee()},
	}}
	if ownerPromote {
		ops = append(ops, OperationRule{
			Ops:        []Operation{OpPromoteProfile},
			Principals: []PrincipalRef{RefOwner()},
			Requires: []Condition{{OidcStepUp: &OidcStepUpCond{
				RequiredAmr: []string{"webauthn"}, OperationBound: true, FreshForSeconds: 300, Binding: 2,
			}}},
		})
	}
	t := tee
	// The TTL the vault stores for a policy without one, so the policy is in
	// stored form as built (the vault never expires an anchor or an F5 key).
	return KeyPolicy{
		Version:    1,
		Principals: PrincipalSet{Owner: owner, Tees: []Principal{{Tee: &t}}},
		Operations: ops,
		Mutability: Mutability{Immutable: []PolicyField{FieldOperations, FieldMutability, FieldOwner}},
		Lifecycle:  Lifecycle{TTLSeconds: DefaultKeyTTLSeconds},
	}
}

// AnchorMember is one vault member's anchor operations (*Client).
type AnchorMember interface {
	ReadAnchor(ctx context.Context, handle string) (AnchorState, error)
	AdvanceAnchor(ctx context.Context, handle string, from uint64, prev, next [32]byte) (AnchorState, error)
	SyncAnchor(ctx context.Context, handle string, s AnchorState) (AnchorState, error)
}

func anchorB64(h [32]byte) string { return base64.RawURLEncoding.EncodeToString(h[:]) }

func (c *Client) anchorCall(ctx context.Context, op string, body map[string]any) (AnchorState, error) {
	payload, err := json.Marshal(map[string]any{op: body})
	if err != nil {
		return AnchorState{}, fmt.Errorf("marshal request: %w", err)
	}
	raw, err := c.sendRaw(ctx, payload)
	if err != nil {
		return AnchorState{}, err
	}
	var env struct {
		AnchorState *struct {
			Version uint64 `json:"version"`
			HashB64 string `json:"hash_b64"`
		} `json:"AnchorState"`
		AnchorRefused *struct {
			Code    string `json:"code"`
			Version uint64 `json:"version"`
			HashB64 string `json:"hash_b64"`
		} `json:"AnchorRefused"`
		Error *string `json:"Error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return AnchorState{}, fmt.Errorf("decode response: %w", err)
	}
	decode := func(v uint64, h string) (AnchorState, error) {
		b, err := base64.RawURLEncoding.DecodeString(h)
		if err != nil || len(b) != 32 {
			return AnchorState{}, errors.New("anchor: the vault returned a malformed hash")
		}
		s := AnchorState{Version: v}
		copy(s.Hash[:], b)
		return s, nil
	}
	switch {
	case env.AnchorState != nil:
		return decode(env.AnchorState.Version, env.AnchorState.HashB64)
	case env.AnchorRefused != nil:
		s, err := decode(env.AnchorRefused.Version, env.AnchorRefused.HashB64)
		if err != nil {
			return AnchorState{}, err
		}
		return AnchorState{}, &AnchorRefusedError{Code: env.AnchorRefused.Code, State: s}
	case env.Error != nil:
		return AnchorState{}, &ErrVaultError{Message: *env.Error}
	}
	return AnchorState{}, ErrUnexpectedResponse
}

// ReadAnchor reads this member's state (refused as anchor_unsynced while it
// is unsynced).
func (c *Client) ReadAnchor(ctx context.Context, handle string) (AnchorState, error) {
	return c.anchorCall(ctx, "ReadAnchor", map[string]any{"handle": handle})
}

// AdvanceAnchor advances this member from (from, prev) to (from+1, next).
func (c *Client) AdvanceAnchor(ctx context.Context, handle string, from uint64, prev, next [32]byte) (AnchorState, error) {
	return c.anchorCall(ctx, "AdvanceAnchor", map[string]any{
		"handle": handle, "from": from, "prev_hash_b64": anchorB64(prev), "next_hash_b64": anchorB64(next),
	})
}

// SyncAnchor brings this member up to s, never backwards.
func (c *Client) SyncAnchor(ctx context.Context, handle string, s AnchorState) (AnchorState, error) {
	return c.anchorCall(ctx, "SyncAnchor", map[string]any{"handle": handle, "version": s.Version, "hash_b64": anchorB64(s.Hash)})
}

// AnchorQuorum reads and writes an anchor across a group's members. Each
// member must be a connection dialled against the caller's pinned vault
// measurements: a member that failed verification is not in Members, and
// counts for neither R nor W.
type AnchorQuorum struct {
	Members []AnchorMember
	N, R, W int
}

// NewAnchorQuorum takes a group of n members (len(members) may be smaller,
// when some failed verification) and sets R = W = n/2 + 1, so R + W > n.
func NewAnchorQuorum(n int, members []AnchorMember) (*AnchorQuorum, error) {
	if n < 1 || len(members) > n {
		return nil, fmt.Errorf("anchor: %d members for a group of %d", len(members), n)
	}
	q := &AnchorQuorum{Members: members, N: n, R: n/2 + 1, W: n/2 + 1}
	if q.R+q.W <= q.N {
		return nil, fmt.Errorf("anchor: R %d + W %d must exceed N %d", q.R, q.W, q.N)
	}
	return q, nil
}

// memberResult is one member's answer to a fanned-out call.
type memberResult struct {
	state AnchorState
	err   error
}

// fanOut calls every member at once, one goroutine each, and waits for all of
// them, so a round costs one member's latency instead of the sum. The results
// come back in member order, one per member, so each member's answer counts
// exactly once, as with sequential calls.
func (q *AnchorQuorum) fanOut(call func(AnchorMember) (AnchorState, error)) []memberResult {
	out := make([]memberResult, len(q.Members))
	var wg sync.WaitGroup
	for i, m := range q.Members {
		wg.Add(1)
		go func(i int, m AnchorMember) {
			defer wg.Done()
			s, err := call(m)
			out[i] = memberResult{state: s, err: err}
		}(i, m)
	}
	wg.Wait()
	return out
}

func (q *AnchorQuorum) check() error {
	if q.R+q.W <= q.N || q.R < 1 || q.W < 1 || q.R > q.N || q.W > q.N {
		return fmt.Errorf("anchor: R %d + W %d must exceed N %d", q.R, q.W, q.N)
	}
	return nil
}

// Load reads the anchor: the highest version among at least R synced
// members. ok is false while the anchor is at version 0. Members found
// unsynced or behind are then synced up to that state.
func (q *AnchorQuorum) Load(ctx context.Context, handle string) (version uint64, hash [32]byte, ok bool, err error) {
	if err := q.check(); err != nil {
		return 0, hash, false, err
	}
	var synced []AnchorState
	var behind []AnchorMember
	results := q.fanOut(func(m AnchorMember) (AnchorState, error) { return m.ReadAnchor(ctx, handle) })
	for i, m := range q.Members {
		s, err := results[i].state, results[i].err
		if err != nil {
			var r *AnchorRefusedError
			if errors.As(err, &r) && r.Code == "anchor_unsynced" {
				behind = append(behind, m)
			}
			continue
		}
		synced = append(synced, s)

	}
	if len(synced) < q.R {
		return 0, hash, false, ErrAnchorUnsynced
	}
	best := synced[0]
	for _, s := range synced[1:] {
		if s.Version > best.Version {
			best = s
		}
	}
	for _, s := range synced {
		if s.Version == best.Version && !bytes.Equal(s.Hash[:], best.Hash[:]) {
			return 0, hash, false, ErrAnchorConflict
		}
	}
	for _, m := range behind {
		_, _ = m.SyncAnchor(ctx, handle, best)
	}
	return best.Version, best.Hash, best.Version > 0, nil
}

// Advance moves the anchor from (from, prev) to (from+1, next) on at least W
// members. A retry with the same values converges.
func (q *AnchorQuorum) Advance(ctx context.Context, handle string, from uint64, prev, next [32]byte) error {
	if err := q.check(); err != nil {
		return err
	}
	want := AnchorState{Version: from + 1, Hash: next}
	if from+1 == 0 {
		return ErrAnchorMismatch
	}
	accepted, diverged := 0, false
	results := q.fanOut(func(m AnchorMember) (AnchorState, error) { return m.AdvanceAnchor(ctx, handle, from, prev, next) })
	for _, res := range results {
		s, err := res.state, res.err
		if err == nil {
			if s == want {
				accepted++
			}
			continue
		}
		var r *AnchorRefusedError
		if errors.As(err, &r) && r.Code == "anchor_mismatch" && r.State != want {
			diverged = true
		}
	}
	if accepted >= q.W {
		return nil
	}
	if diverged {
		return ErrAnchorMismatch
	}
	return ErrAnchorQuorum
}

// Repair installs (version, hash) on every member that accepts it: those
// below or at it. It must come from a reference the platform host cannot roll
// back, approved by its owner; it succeeds only if at least W members accept.
// A member holding a newer state refuses, and so does the repair.
func (q *AnchorQuorum) Repair(ctx context.Context, handle string, version uint64, hash [32]byte) error {
	if err := q.check(); err != nil {
		return err
	}
	want := AnchorState{Version: version, Hash: hash}
	accepted, stale, conflict := 0, false, false
	results := q.fanOut(func(m AnchorMember) (AnchorState, error) { return m.SyncAnchor(ctx, handle, want) })
	for _, res := range results {
		s, err := res.state, res.err
		if err == nil {
			if s == want {
				accepted++
			}
			continue
		}
		var r *AnchorRefusedError
		if errors.As(err, &r) {
			stale = stale || r.Code == "anchor_stale_sync"
			conflict = conflict || r.Code == "anchor_conflict"
		}
	}
	switch {
	case stale:
		return ErrAnchorRepairStale
	case conflict:
		return ErrAnchorConflict
	case accepted < q.W:
		return ErrAnchorQuorum
	}
	return nil
}

// MigrateAnchor carries an anchor to a new group: it reads the old group's
// quorum state and syncs it onto the new group's members, which must already
// hold the anchor at version 0 (created with AnchorGenesisMaterial and
// NewAnchorPolicy). The old group stays up until this returns nil.
func MigrateAnchor(ctx context.Context, from, to *AnchorQuorum, handle string) (AnchorState, error) {
	v, h, _, err := from.Load(ctx, handle)
	if err != nil {
		return AnchorState{}, err
	}
	s := AnchorState{Version: v, Hash: h}
	if v == 0 {
		return s, nil
	}
	if err := to.Repair(ctx, handle, v, h); err != nil {
		return AnchorState{}, err
	}
	gv, gh, _, err := to.Load(ctx, handle)
	if err != nil {
		return AnchorState{}, err
	}
	if gv != v || gh != h {
		return AnchorState{}, ErrAnchorConflict
	}
	return s, nil
}

// RetireTee removes enclave teeIndex (its position in GetPolicy's tees) from
// an anchor or an F5 derivation key on this member. The owner's approval
// binds op BindRetireTee with target ProfileBindingDigest of that profile;
// a member whose tees[teeIndex] has another digest refuses it. Returns the
// new policy version.
func (c *Client) RetireTee(ctx context.Context, handle string, teeIndex uint32) (uint32, error) {
	payload, err := json.Marshal(map[string]any{"RetireTee": map[string]any{
		"handle": handle, "tee_index": teeIndex, "binding": c.bindingFor(ctx),
	}})
	if err != nil {
		return 0, fmt.Errorf("marshal request: %w", err)
	}
	raw, err := c.sendRaw(ctx, payload)
	if err != nil {
		return 0, err
	}
	var env struct {
		PolicyUpdated *struct {
			PolicyVersion uint32 `json:"policy_version"`
		} `json:"PolicyUpdated"`
		Error *string `json:"Error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return 0, fmt.Errorf("decode response: %w", err)
	}
	switch {
	case env.PolicyUpdated != nil:
		return env.PolicyUpdated.PolicyVersion, nil
	case env.Error != nil:
		return 0, &ErrVaultError{Message: *env.Error}
	}
	return 0, ErrUnexpectedResponse
}

// NewF5DerivePolicy is the one policy shape for an app's F5 derivation key
// (an HmacSha256Key at apps.privasys.org/<app id hex>/f5/derive), created with
// the exportable flag set (F5DeriveExportable): the enclave tee (and any
// release of it the owner later promotes) may Mac and ExportKey, the export
// being what carries the key to a new vault group at a roll; with
// ownerPromote, the owner may promote a new measurement behind a WebAuthn
// step-up; no person may export or use the key; Operations, Mutability and
// Owner immutable, and no person may change any field. The vault never
// expires this key; old enclaves are retired with RetireTee.
func NewF5DerivePolicy(owner Principal, tee AttestationProfile, ownerPromote bool) KeyPolicy {
	p := NewAnchorPolicy(owner, tee, ownerPromote)
	p.Operations[0].Ops = []Operation{OpMac, OpExportKey}
	return p
}

// F5DeriveExportable is the exportable flag an F5 derivation key is created
// with. A key created without it can never be exported, so never carried to
// another group: it would be lost when its group retires.
const F5DeriveExportable = true
