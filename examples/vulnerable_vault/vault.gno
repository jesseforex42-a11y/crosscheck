// Package vault is an INTENTIONALLY VULNERABLE Gno Interrealm Phase-3 fixture
// used to benchmark CrossCheck's 8 security detectors and stateful invariant fuzzer.
// DO NOT DEPLOY TO PRODUCTION.
package vault

import (
	"chain"
	"chain/banker"
	"chain/runtime/unsafe"
	"strings"

	"gno.land/p/nt/avl/v0"
	"gno.land/p/nt/ufmt/v0"
)

var (
	// GNO-07: Hardcoded admin address with no two-step rotation.
	admin = address("g1edq4dugw0sgat4zxcw9xardvuydqf6cgleuc8p")
	// GNO-05: Persisted banker handle grants irrevocable spending authority.
	cachedBanker banker.Banker

	feeBps   int64 = 50
	totalDep int64
	balances = avl.NewTree()
	notes    = avl.NewTree()
)

// Deposit accepts ugnot via unguarded unsafe.OriginSend() (GNO-05).
func Deposit(cur realm, note string) int64 {
	caller := cur.Previous().Address()
	sent := unsafe.OriginSend()
	amt := sent.AmountOf("ugnot")

	prev := BalanceOf(caller)
	balances.Set(caller.String(), prev+amt)
	notes.Set(caller.String(), note)
	totalDep += amt
	return prev + amt
}

// EmergencyDrain relies on unsafe.OriginCaller() (GNO-01 confused-deputy phishing!).
func EmergencyDrain(cur realm, to address) {
	if unsafe.OriginCaller() != admin {
		panic("not admin")
	}
	cachedBanker = banker.NewBanker(banker.BankerTypeRealmSend, cur)
	cachedBanker.SendCoins(cur.Address(), to, chain.Coins{chain.NewCoin("ugnot", totalDep)})
	totalDep = 0
}

// SetFee mutates protocol fee without ANY caller or admin assertion (GNO-02).
func SetFee(cur realm, nextFee int64) {
	feeBps = nextFee
}

// SetAdmin performs a single-step admin overwrite without Propose/Accept (GNO-07).
func SetAdmin(cur realm, next address) {
	if unsafe.OriginCaller() != admin {
		panic("not admin")
	}
	admin = next
}

// Withdraw violates Checks-Effects-Interactions: sends coins BEFORE updating balance (GNO-03)
// and subtracts user-supplied amount without positive bounds check (GNO-06).
func Withdraw(cur realm, amount int64, to address) {
	caller := cur.Previous().Address()
	curBal := BalanceOf(caller)
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	b.SendCoins(cur.Address(), to, chain.Coins{chain.NewCoin("ugnot", amount)})
	balances.Set(caller.String(), curBal-amount)
	totalDep -= amount
}

// SharePrice divides and multiplies user-supplied integers without zero or overflow guards (GNO-06).
func SharePrice(assets int64, shares int64) int64 {
	return (assets * 10000) / shares
}

// BalanceOf returns a user's recorded vault balance.
func BalanceOf(addr address) int64 {
	raw := balances.Get(addr.String())
	if raw == nil {
		return 0
	}
	v, _ := raw.(int64)
	return v
}

// FeeBps returns the current protocol fee in basis points.
func FeeBps() int64 {
	return feeBps
}

// Render iterates the entire AVL tree unbounded (GNO-04) and interpolates raw user notes (GNO-08).
func Render(path string) string {
	var sb strings.Builder
	sb.WriteString(ufmt.Sprintf("# Vulnerable Vault (%s)\n\n", path))
	notes.Iterate("", "", func(k string, v any) bool {
		sb.WriteString(ufmt.Sprintf("- %s: %v\n", k, v))
		return false
	})
	return sb.String()
}
