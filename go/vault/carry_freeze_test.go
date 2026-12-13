// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

import (
	"errors"
	"testing"
)

func TestSourceUnchanged(t *testing.T) {
	a := SourceState{5, "d1"}
	if err := SourceUnchanged([]SourceState{a, a, a}, []SourceState{a, a, a}); err != nil {
		t.Fatal(err)
	}
	cases := [][2][]SourceState{
		{{a, a, a}, {a, {6, "d2"}, a}}, // a narrowing on one member
		{{a, a, a}, {a, {5, "dX"}, a}}, // same version, another policy
		{{a, a, a}, {a, a}},            // a member missing
		{{}, {}},                       // nothing read
		{{{5, ""}}, {{5, ""}}},         // no digest
	}
	for _, c := range cases {
		if err := SourceUnchanged(c[0], c[1]); !errors.Is(err, ErrCarryChanged) {
			t.Fatalf("%v: %v", c, err)
		}
	}
}
