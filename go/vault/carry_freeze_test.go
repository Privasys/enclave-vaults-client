// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

import (
	"errors"
	"testing"
)

func TestSourceUnchanged(t *testing.T) {
	if err := SourceUnchanged([]uint32{5, 5, 5}, []uint32{5, 5, 5}); err != nil {
		t.Fatal(err)
	}
	// A narrowing on one member during the carry, a member missing, nothing read.
	for _, c := range [][2][]uint32{{{5, 5, 5}, {5, 6, 5}}, {{5, 5, 5}, {5, 5}}, {{}, {}}} {
		if err := SourceUnchanged(c[0], c[1]); !errors.Is(err, ErrCarryChanged) {
			t.Fatalf("%v: %v", c, err)
		}
	}
}
