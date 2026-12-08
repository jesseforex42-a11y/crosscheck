package fuzzer

import (
	"testing"

	"github.com/alpharail-studio/crosscheck/pkg/analyzer"
)

func TestStatefulFuzzDetectsVulnerableVaultInvariants(t *testing.T) {
	vulnSrc := `package vault
import (
	"chain"
	"chain/banker"
	"chain/runtime/unsafe"
	"gno.land/p/nt/avl/v0"
)
var (
	owner    = address("g1edq4dugw0sgat4zxcw9xardvuydqf6cgleuc8p")
	feeBps   int64
	balances = avl.NewTree()
)
func SetFee(cur realm, next int64) {
	feeBps = next
}
func Withdraw(cur realm, amount int64) {
	caller := unsafe.OriginCaller()
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	b.SendCoins(cur.Address(), caller, chain.Coins{chain.NewCoin("ugnot", amount)})
	balances.Set(caller.String(), int64(0))
}
`
	rep, err := analyzer.AnalyzeSources("gno.land/r/demo/vuln", map[string]string{"vault.gno": vulnSrc})
	if err != nil {
		t.Fatalf("AnalyzeSources failed: %v", err)
	}

	f1 := RunStatefulFuzz(rep, 42, 200)
	f2 := RunStatefulFuzz(rep, 42, 200)

	if f1.Passed {
		t.Fatalf("expected stateful fuzzer to fail invariants on vulnerable vault")
	}
	if len(f1.Failures) < 3 {
		t.Fatalf("expected >= 3 invariant failures, got %d (%+v)", len(f1.Failures), f1.Failures)
	}
	if len(f1.Failures) != len(f2.Failures) || f1.Failures[0].Step != f2.Failures[0].Step {
		t.Fatalf("expected deterministic replay for identical seed")
	}
}

func TestStatefulFuzzPassesHardenedRealm(t *testing.T) {
	cleanSrc := `package safe
import (
	"gno.land/p/nt/markdown/sanitize/v0"
	"gno.land/p/nt/ufmt/v0"
)
var owner address
func init(cur realm) {
	owner = cur.Previous().Address()
}
func Render(path string) string {
	return ufmt.Sprintf("# Safe %s", sanitize.InlineText(path))
}
`
	rep, err := analyzer.AnalyzeSources("gno.land/r/demo/safe", map[string]string{"safe.gno": cleanSrc})
	if err != nil {
		t.Fatalf("AnalyzeSources failed: %v", err)
	}
	fr := RunStatefulFuzz(rep, 1337, 250)
	if !fr.Passed || len(fr.Failures) != 0 {
		t.Fatalf("expected 0 invariant failures on hardened realm, got %+v", fr.Failures)
	}
}
