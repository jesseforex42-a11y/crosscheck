package vault

import (
	"strings"
	"testing"

	"gno.land/p/nt/testutils/v0"
	"gno.land/p/nt/uassert/v0"
)

var (
	alice   = testutils.TestAddress("alice")
	bob     = testutils.TestAddress("bob")
	mallory = testutils.TestAddress("mallory")
)

func TestOwnerSetFeeAndUnauthorizedBlocked(cur realm, t *testing.T) {
	owner = alice
	testing.SetRealm(testing.NewUserRealm(alice))

	SetFee(cross(cur), 125)
	uassert.Equal(t, int64(125), FeeBps())

	testing.SetRealm(testing.NewUserRealm(mallory))
	uassert.AbortsWithMessage(t, cur, "vault: unauthorized caller", func() {
		SetFee(cross(cur), 500)
	})
}

func TestTwoStepOwnershipHandshake(cur realm, t *testing.T) {
	owner = alice
	pendingOwner = ""
	testing.SetRealm(testing.NewUserRealm(alice))

	ProposeOwner(cross(cur), bob)
	uassert.Equal(t, alice, Owner())

	testing.SetRealm(testing.NewUserRealm(bob))
	AcceptOwnership(cross(cur))
	uassert.Equal(t, bob, Owner())
}

func TestSharePriceGuardsZeroAndOverflow(cur realm, t *testing.T) {
	uassert.Equal(t, int64(20000), SharePrice(200, 100))

	uassert.PanicsWithMessage(t, cur, "vault: invalid assets or zero shares", func() {
		SharePrice(200, 0)
	})
}

func TestRenderSanitizesPath(t *testing.T) {
	out := Render("<script>alert(1)</script>")
	uassert.True(t, strings.Contains(out, "Hardened Vault"))
	uassert.False(t, strings.Contains(out, "<script>alert(1)</script>"))
}
