// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeAnchor follows the vault's rules (enclave-os-vault anchor_state.rs).
type fakeAnchor struct {
	s      AnchorState
	synced bool
	down   bool
}

var errDown = errors.New("member down")

func (f *fakeAnchor) ReadAnchor(_ context.Context, _ string) (AnchorState, error) {
	if f.down {
		return AnchorState{}, errDown
	}
	if !f.synced {
		return AnchorState{}, &AnchorRefusedError{Code: "anchor_unsynced", State: f.s}
	}
	return f.s, nil
}

func (f *fakeAnchor) AdvanceAnchor(_ context.Context, _ string, from uint64, prev, next [32]byte) (AnchorState, error) {
	if f.down {
		return AnchorState{}, errDown
	}
	if f.s.Version == from && f.s.Hash == prev {
		f.s = AnchorState{Version: from + 1, Hash: next}
		f.synced = true
		return f.s, nil
	}
	if f.s.Version == from+1 && f.s.Hash == next {
		return f.s, nil
	}
	return AnchorState{}, &AnchorRefusedError{Code: "anchor_mismatch", State: f.s}
}

func (f *fakeAnchor) SyncAnchor(_ context.Context, _ string, s AnchorState) (AnchorState, error) {
	if f.down {
		return AnchorState{}, errDown
	}
	switch {
	case s.Version > f.s.Version || (s.Version == f.s.Version && s.Hash == f.s.Hash):
		f.s = s
		f.synced = true
		return f.s, nil
	case s.Version == f.s.Version:
		return AnchorState{}, &AnchorRefusedError{Code: "anchor_conflict", State: f.s}
	}
	return AnchorState{}, &AnchorRefusedError{Code: "anchor_stale_sync", State: f.s}
}

func h(b byte) (out [32]byte) {
	for i := range out {
		out[i] = b
	}
	return
}

// group of four members, freshly created (synced at genesis).
func group(t *testing.T) ([]*fakeAnchor, *AnchorQuorum) {
	t.Helper()
	fs := []*fakeAnchor{{synced: true}, {synced: true}, {synced: true}, {synced: true}}
	ms := make([]AnchorMember, len(fs))
	for i, f := range fs {
		ms[i] = f
	}
	q, err := NewAnchorQuorum(4, ms)
	if err != nil {
		t.Fatal(err)
	}
	return fs, q
}

func restartAll(fs []*fakeAnchor) {
	for _, f := range fs {
		f.synced = false
	}
}

var ctx = context.Background()

func TestQuorumSizes(t *testing.T) {
	_, q := group(t)
	if q.R != 3 || q.W != 3 {
		t.Fatalf("R %d W %d", q.R, q.W)
	}
	bad := &AnchorQuorum{Members: q.Members, N: 4, R: 2, W: 2}
	if _, _, _, err := bad.Load(ctx, "a"); err == nil {
		t.Fatal("R + W <= N accepted")
	}
}

func TestLoadAdvanceLoad(t *testing.T) {
	_, q := group(t)
	if v, _, ok, err := q.Load(ctx, "a"); err != nil || ok || v != 0 {
		t.Fatalf("genesis: %d %v %v", v, ok, err)
	}
	if err := q.Advance(ctx, "a", 0, h(0), h(1)); err != nil {
		t.Fatal(err)
	}
	if v, hh, ok, err := q.Load(ctx, "a"); err != nil || !ok || v != 1 || hh != h(1) {
		t.Fatalf("after: %d %v %v", v, ok, err)
	}
}

func TestSplitThenRetryConverges(t *testing.T) {
	fs, q := group(t)
	// The advance reached two members only.
	fs[2].down, fs[3].down = true, true
	if err := q.Advance(ctx, "a", 0, h(0), h(1)); !errors.Is(err, ErrAnchorQuorum) {
		t.Fatalf("partial advance: %v", err)
	}
	fs[2].down, fs[3].down = false, false
	if err := q.Advance(ctx, "a", 0, h(0), h(1)); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if v, _, _, err := q.Load(ctx, "a"); err != nil || v != 1 {
		t.Fatalf("load: %d %v", v, err)
	}
}

func TestDivergenceIsAMismatchAndAConflictFailsClosed(t *testing.T) {
	fs, q := group(t)
	// Two members at (1, A), one at (1, B), one at 0.
	fs[0].s, fs[1].s = AnchorState{1, h(0xA)}, AnchorState{1, h(0xA)}
	fs[2].s = AnchorState{1, h(0xB)}
	if err := q.Advance(ctx, "a", 0, h(0), h(0xC)); !errors.Is(err, ErrAnchorMismatch) {
		t.Fatalf("advance: %v", err)
	}
	if _, _, _, err := q.Load(ctx, "a"); !errors.Is(err, ErrAnchorConflict) {
		t.Fatalf("load: %v", err)
	}
}

func TestAllRestartedRefusesUntilRepair(t *testing.T) {
	fs, q := group(t)
	_ = q.Advance(ctx, "a", 0, h(0), h(1))
	_ = q.Advance(ctx, "a", 1, h(1), h(2))
	restartAll(fs)
	if _, _, _, err := q.Load(ctx, "a"); !errors.Is(err, ErrAnchorUnsynced) {
		t.Fatalf("load after restart: %v", err)
	}
	// An older reference is refused, a current one restores reads.
	if err := q.Repair(ctx, "a", 1, h(1)); !errors.Is(err, ErrAnchorRepairStale) {
		t.Fatalf("older repair: %v", err)
	}
	if err := q.Repair(ctx, "a", 2, h(2)); err != nil {
		t.Fatalf("repair: %v", err)
	}
	if v, _, _, err := q.Load(ctx, "a"); err != nil || v != 2 {
		t.Fatalf("load after repair: %d %v", v, err)
	}
}

func TestARestoredSnapshotCannotWinARead(t *testing.T) {
	fs, q := group(t)
	_ = q.Advance(ctx, "a", 0, h(0), h(1))
	_ = q.Advance(ctx, "a", 1, h(1), h(2))
	// Two members restarted from an old copy at (1, h1): unsynced.
	fs[0].s, fs[0].synced = AnchorState{1, h(1)}, false
	fs[1].s, fs[1].synced = AnchorState{1, h(1)}, false
	if _, _, _, err := q.Load(ctx, "a"); !errors.Is(err, ErrAnchorUnsynced) {
		t.Fatalf("two synced of four: %v", err)
	}
	// One comes back synced through an advance: three synced, the read
	// returns the newest state and syncs the laggard up.
	if err := q.Advance(ctx, "a", 2, h(2), h(3)); err == nil {
		t.Fatal("advance reached W with two stale members")
	}
}

func TestMigrateCarriesTheState(t *testing.T) {
	_, from := group(t)
	_ = from.Advance(ctx, "a", 0, h(0), h(1))
	_ = from.Advance(ctx, "a", 1, h(1), h(2))
	_, to := group(t)
	s, err := MigrateAnchor(ctx, from, to, "a")
	if err != nil || s.Version != 2 {
		t.Fatalf("migrate: %+v %v", s, err)
	}
	if v, hh, _, err := to.Load(ctx, "a"); err != nil || v != 2 || hh != h(2) {
		t.Fatalf("new group: %d %v", v, err)
	}
}

func TestAnchorPolicyShape(t *testing.T) {
	p := NewAnchorPolicy(Principal{Oidc: &OidcPrincipal{Issuer: "https://privasys.id", Sub: "o"}}, AttestationProfile{Name: "av"}, true)
	b, _ := json.Marshal(p)
	var back map[string]any
	_ = json.Unmarshal(b, &back)
	ops := back["operations"].([]any)
	if len(ops) != 2 {
		t.Fatalf("rules: %s", b)
	}
	if string(b) == "" || len(p.Mutability.Immutable) != 3 || len(p.Mutability.OwnerCan) != 0 {
		t.Fatalf("mutability: %s", b)
	}
	if len(AnchorGenesisMaterial()) != 40 {
		t.Fatal("genesis length")
	}
}

// The F5 derivation key's policy is the one agreed on 2026-12-12: the enclave
// (AnyTee) may Mac and ExportKey, exactly, the export being what carries the
// key at a group roll; the owner may only promote, behind a step-up; no
// person may Mac or export; Operations, Mutability and Owner immutable, no
// mutable field for anyone; created exportable.
func TestF5DerivePolicyShape(t *testing.T) {
	for _, promote := range []bool{true, false} {
		p := NewF5DerivePolicy(Principal{Oidc: &OidcPrincipal{Issuer: "https://privasys.id", Sub: "o"}}, AttestationProfile{Name: "av"}, promote)
		want := 1
		if promote {
			want = 2
		}
		if len(p.Operations) != want {
			t.Fatalf("promote=%v rules: %+v", promote, p.Operations)
		}
		tee := p.Operations[0]
		if len(tee.Ops) != 2 || tee.Ops[0] != OpMac || tee.Ops[1] != OpExportKey {
			t.Fatalf("enclave ops: %+v", tee.Ops)
		}
		if len(tee.Principals) != 1 || !tee.Principals[0].AnyTee || len(tee.Requires) != 0 {
			t.Fatalf("enclave rule: %+v", tee)
		}
		for _, r := range p.Operations {
			for _, pr := range r.Principals {
				if pr.AnyTee || pr.Tee != nil {
					continue
				}
				// A person's rule: only the owner's promote, behind a step-up.
				if !pr.Owner || len(r.Ops) != 1 || r.Ops[0] != OpPromoteProfile ||
					len(r.Requires) != 1 || r.Requires[0].OidcStepUp == nil {
					t.Fatalf("a person's rule beyond the owner's promote: %+v", r)
				}
			}
		}
		m := p.Mutability
		if len(m.Immutable) != 3 || len(m.OwnerCan) != 0 || len(m.ManagerCan) != 0 {
			t.Fatalf("mutability: %+v", m)
		}
	}
	if !F5DeriveExportable {
		t.Fatal("an F5 derivation key is created exportable, or it can never move group")
	}
	// The anchor policy is unchanged by building the F5 one.
	a := NewAnchorPolicy(Principal{}, AttestationProfile{}, false)
	if len(a.Operations[0].Ops) != 3 {
		t.Fatal("anchor ops changed")
	}
}

// vaultNormalise is the vault's normalise_policy (enclave-os-vault lib.rs):
// a TTL of 0 becomes the default, one above the maximum the maximum, and TEE
// hex is lower-cased. CanonicalPolicy refuses a policy this would change.
func vaultNormalise(p KeyPolicy) KeyPolicy {
	b, _ := json.Marshal(p)
	var q KeyPolicy
	_ = json.Unmarshal(b, &q)
	if q.Lifecycle.TTLSeconds == 0 {
		q.Lifecycle.TTLSeconds = DefaultKeyTTLSeconds
	}
	if q.Lifecycle.TTLSeconds > MaxKeyTTLSeconds {
		q.Lifecycle.TTLSeconds = MaxKeyTTLSeconds
	}
	for _, pr := range q.Principals.Tees {
		if pr.Tee == nil {
			continue
		}
		for i := range pr.Tee.Measurements {
			m := &pr.Tee.Measurements[i]
			m.Mrenclave = strings.ToLower(m.Mrenclave)
			if m.Tdx != nil {
				m.Tdx.Mrtd = strings.ToLower(m.Tdx.Mrtd)
				m.Tdx.Rtmr1 = strings.ToLower(m.Tdx.Rtmr1)
				m.Tdx.Rtmr2 = strings.ToLower(m.Tdx.Rtmr2)
			}
		}
		for i := range pr.Tee.RequiredOIDs {
			pr.Tee.RequiredOIDs[i].Value = strings.ToLower(pr.Tee.RequiredOIDs[i].Value)
		}
	}
	return q
}

// The anchor and F5 policies are built in the vault's stored form, so a
// stored policy compares equal to the constructor's (CanonicalPolicy).
func TestAnchorAndF5PoliciesAreInStoredForm(t *testing.T) {
	owner := Principal{Oidc: &OidcPrincipal{Issuer: "https://privasys.id", Sub: "o"}}
	tee := AttestationProfile{
		Name: "av",
		Measurements: []Measurement{{Tdx: &TdxMeasurement{
			Mrtd: strings.Repeat("a1", 48), Rtmr1: strings.Repeat("b2", 48), Rtmr2: strings.Repeat("c3", 48),
		}}},
		RequiredOIDs:          []OidRequirement{{OID: "1.3.6.1.4.1.65230.4.2", Value: strings.Repeat("d4", 32)}},
		AcceptableTCBStatuses: []string{},
	}
	for name, p := range map[string]KeyPolicy{
		"anchor":         NewAnchorPolicy(owner, tee, true),
		"anchor no-prom": NewAnchorPolicy(owner, tee, false),
		"f5":             NewF5DerivePolicy(owner, tee, true),
	} {
		if p.Lifecycle.TTLSeconds != DefaultKeyTTLSeconds {
			t.Fatalf("%s: ttl %d", name, p.Lifecycle.TTLSeconds)
		}
		a, _ := json.Marshal(p)
		b, _ := json.Marshal(vaultNormalise(p))
		if string(a) != string(b) {
			t.Fatalf("%s: not in stored form\n built %s\nstored %s", name, a, b)
		}
	}
}

// slowAnchor delays every call and counts them, to show the quorum asks its
// members at once and each exactly once.
type slowAnchor struct {
	*fakeAnchor
	delay time.Duration
	calls *int32
}

func (s slowAnchor) ReadAnchor(ctx context.Context, h string) (AnchorState, error) {
	atomic.AddInt32(s.calls, 1)
	time.Sleep(s.delay)
	return s.fakeAnchor.ReadAnchor(ctx, h)
}

func (s slowAnchor) AdvanceAnchor(ctx context.Context, h string, from uint64, prev, next [32]byte) (AnchorState, error) {
	atomic.AddInt32(s.calls, 1)
	time.Sleep(s.delay)
	return s.fakeAnchor.AdvanceAnchor(ctx, h, from, prev, next)
}

func (s slowAnchor) SyncAnchor(ctx context.Context, h string, st AnchorState) (AnchorState, error) {
	atomic.AddInt32(s.calls, 1)
	time.Sleep(s.delay)
	return s.fakeAnchor.SyncAnchor(ctx, h, st)
}

func TestAnchorQuorumAsksMembersAtOnceAndCountsEachOnce(t *testing.T) {
	ctx := context.Background()
	const delay = 150 * time.Millisecond
	var calls int32
	fakes := []*fakeAnchor{{synced: true}, {synced: true}, {synced: true}}
	members := make([]AnchorMember, len(fakes))
	for i, f := range fakes {
		members[i] = slowAnchor{fakeAnchor: f, delay: delay, calls: &calls}
	}
	q, err := NewAnchorQuorum(3, members)
	if err != nil {
		t.Fatal(err)
	}
	var zero, h1 [32]byte
	h1[0] = 1

	start := time.Now()
	if err := q.Advance(ctx, "a", 0, zero, h1); err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el >= 2*delay {
		t.Fatalf("advance took %v: members were asked one after another", el)
	}
	if calls != 3 {
		t.Fatalf("%d calls for 3 members", calls)
	}

	start = time.Now()
	v, h, ok, err := q.Load(ctx, "a")
	if err != nil || !ok || v != 1 || h != h1 {
		t.Fatalf("load: %d %v %v %v", v, h, ok, err)
	}
	if el := time.Since(start); el >= 2*delay {
		t.Fatalf("load took %v", el)
	}

	// W stays exact: with 2 of 3 down, an advance fails for want of a quorum.
	fakes[1].down, fakes[2].down = true, true
	var h2 [32]byte
	h2[0] = 2
	if err := q.Advance(ctx, "a", 1, h1, h2); !errors.Is(err, ErrAnchorQuorum) {
		t.Fatalf("2 of 3 down: %v", err)
	}
}
