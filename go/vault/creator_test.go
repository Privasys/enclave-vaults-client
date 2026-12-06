// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func ownTDX() OwnIdentity {
	return OwnIdentity{AppID: "ab" + strings.Repeat("0", 30), Measurement: "11", RTMR1: "22", RTMR2: "33"}
}

func teeBy(o OwnIdentity) *KeyCreator {
	return &KeyCreator{Kind: CreatorTEE, AppID: o.AppID, TEE: "tdx", Measurement: o.Measurement, RTMR1: o.RTMR1, RTMR2: o.RTMR2,
		WorkloadDigest: "44", GrantSub: "owner", GrantPlatform: "privasys-platform"}
}

func TestCheckOwnCreator(t *testing.T) {
	own := ownTDX()
	mine := teeBy(own)
	if err := CheckOwnCreator(3, []*KeyCreator{mine, mine, mine}, own); err != nil {
		t.Fatal(err)
	}
	// Case and spaces in hex are not a difference.
	up := *mine
	up.AppID = strings.ToUpper(up.AppID)
	if err := CheckOwnCreator(2, []*KeyCreator{&up, &up}, own); err != nil {
		t.Fatal(err)
	}
	other := *mine
	other.AppID = "cd" + strings.Repeat("0", 30)
	otherM := *mine
	otherM.RTMR1 = "99"
	hok := &KeyCreator{Kind: CreatorHolderOfKey, CNF: "thumb", GrantSub: "x", GrantPlatform: "privasys-platform"}
	differ := *mine
	differ.GrantSub = "someone-else"
	for name, c := range map[string][]*KeyCreator{
		"another app":         {&other, &other},
		"another measurement": {&otherM, &otherM},
		"holder of key":       {hok, hok},
		"a member silent":     {mine, nil, mine},
		"members disagree":    {mine, &differ},
		"nobody answered":     {},
		"unknown kind":        {{Kind: "admin"}},
	} {
		err := CheckOwnCreator(len(c), c, own)
		if err == nil || (name != "unknown kind" && name != "nobody answered" && !errors.Is(err, ErrNotOwnCreator)) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	// A list built from the answers only (two of three members) never passes.
	if err := CheckOwnCreator(3, []*KeyCreator{mine, mine}, own); !errors.Is(err, ErrNotOwnCreator) {
		t.Errorf("a short list: %v", err)
	}
	if err := CheckOwnCreator(1, []*KeyCreator{mine, mine}, own); !errors.Is(err, ErrNotOwnCreator) {
		t.Errorf("a long list: %v", err)
	}
	if err := CheckOwnCreator(0, nil, own); err == nil {
		t.Error("a group of no members judged a key")
	}
	if err := CheckOwnCreator(1, []*KeyCreator{mine}, OwnIdentity{AppID: own.AppID}); err == nil {
		t.Error("an incomplete own identity judged a key")
	}
	// SGX: no registers on either side.
	sgx := OwnIdentity{AppID: own.AppID, Measurement: "aa"}
	if err := CheckOwnCreator(1, []*KeyCreator{teeBy(sgx)}, sgx); err != nil {
		t.Fatal(err)
	}
}

// The vault's stored form (enclave-os-vault creator_tests) reads here.
func TestKeyInfoCreatorWireForm(t *testing.T) {
	var info KeyInfo
	raw := `{"handle":"h","key_type":"RawShare","exportable":false,"created_at":1,"expires_at":2,"policy_version":1,
	 "creator":{"kind":"tee","app_id":"ab","tee":"tdx","measurement":"11","rtmr1":"22","rtmr2":"33","workload_digest":"44","grant_sub":"s","grant_platform":"privasys-platform"}}`
	if err := json.Unmarshal([]byte(raw), &info); err != nil || info.Creator == nil || info.Creator.Kind != CreatorTEE || info.Creator.RTMR2 != "33" {
		t.Fatalf("%+v %v", info.Creator, err)
	}
	var old KeyInfo
	if err := json.Unmarshal([]byte(`{"handle":"h","key_type":"RawShare"}`), &old); err != nil || old.Creator != nil {
		t.Fatal("a key info without a creator")
	}
}
