// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

package vault

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// ProfileBindingDigest is a promote's target (wire formats §5, §14.4): one
// line per measurement ("mrenclave:<hex>", or "mrtd:", "rtmr1:", "rtmr2:" for
// TDX), one per required OID ("oid:<oid>=<value>") and one per pinned
// platform ("platform:<id>"), values in lower case (an OID itself as given),
// sorted, joined by "\n", then hex SHA-256. Byte-identical to the vault's
// profile_binding_digest: without pinning there is no platform line, so the
// digest of an unpinned profile is what it always was.
func ProfileBindingDigest(p AttestationProfile) string {
	var parts []string
	for _, m := range p.Measurements {
		switch {
		case m.Tdx != nil:
			parts = append(parts, "mrtd:"+strings.ToLower(m.Tdx.Mrtd),
				"rtmr1:"+strings.ToLower(m.Tdx.Rtmr1),
				"rtmr2:"+strings.ToLower(m.Tdx.Rtmr2))
		case m.Mrenclave != "":
			parts = append(parts, "mrenclave:"+strings.ToLower(m.Mrenclave))
		}
	}
	for _, o := range p.RequiredOIDs {
		parts = append(parts, "oid:"+o.OID+"="+strings.ToLower(o.Value))
	}
	for _, id := range p.AllowedPlatformIDs {
		parts = append(parts, "platform:"+strings.ToLower(id))
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:])
}
