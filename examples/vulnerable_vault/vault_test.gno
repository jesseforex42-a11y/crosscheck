package vault

import (
	"testing"

	"gno.land/p/nt/testutils/v0"
	"gno.land/p/nt/uassert/v0"
)

func TestUnguardedSetFeeExploit(cur realm, t *testing.T) {
	mallory := testutils.TestAddress("mallory")
	testing.SetRealm(testing.NewUserRealm(mallory))

	// Demonstrates GNO-02: unprivileged Mallory hijacks protocol feeBps!
	SetFee(cross(cur), 9999)
	uassert.Equal(t, int64(9999), FeeBps())
}

func TestSharePriceNormalCase(t *testing.T) {
	uassert.Equal(t, int64(20000), SharePrice(200, 100))
}
