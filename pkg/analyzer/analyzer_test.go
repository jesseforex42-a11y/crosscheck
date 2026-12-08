package analyzer

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestGNO01ConfusedDeputyOriginCaller(t *testing.T) {
	src := `package vuln
import "chain/runtime/unsafe"
var owner address
func WithdrawAll(cur realm) {
	if unsafe.OriginCaller() != owner {
		panic("unauth")
	}
}
`
	rep, err := AnalyzeSources("gno.land/r/test/vuln", map[string]string{"vuln.gno": src})
	if err != nil {
		t.Fatalf("AnalyzeSources failed: %v", err)
	}
	assertHasRule(t, rep, "GNO-01")
	if rep.Verdict != VerdictBlock {
		t.Fatalf("expected BLOCK verdict for GNO-01 critical, got %s", rep.Verdict)
	}
}

func TestGNO01AllowsSafePreviousRealm(t *testing.T) {
	src := `package safe
var owner address
func WithdrawAll(cur realm) {
	caller := cur.Previous().Address()
	if caller != owner {
		panic("unauth")
	}
}
`
	rep, err := AnalyzeSources("gno.land/r/test/safe", map[string]string{"safe.gno": src})
	if err != nil {
		t.Fatalf("AnalyzeSources failed: %v", err)
	}
	assertNoRule(t, rep, "GNO-01")
}

func TestGNO02UnguardedCrossingEntrypoint(t *testing.T) {
	src := `package vuln
var feeBps int64
func SetFee(cur realm, next int64) {
	feeBps = next
}
`
	rep, err := AnalyzeSources("gno.land/r/test/vuln2", map[string]string{"vuln.gno": src})
	if err != nil {
		t.Fatalf("AnalyzeSources failed: %v", err)
	}
	assertHasRule(t, rep, "GNO-02")
}

func TestGNO03ReentrancyCEIViolation(t *testing.T) {
	src := `package vuln
import (
	"chain"
	"chain/banker"
	"gno.land/p/nt/avl/v0"
)
var balances = avl.NewTree()
func Withdraw(cur realm, amount int64) {
	caller := cur.Previous().Address()
	if amount <= 0 {
		panic("bad amount")
	}
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	b.SendCoins(cur.Address(), caller, chain.Coins{chain.NewCoin("ugnot", amount)})
	balances.Set(caller.String(), int64(0))
}
`
	rep, err := AnalyzeSources("gno.land/r/test/vuln3", map[string]string{"vuln.gno": src})
	if err != nil {
		t.Fatalf("AnalyzeSources failed: %v", err)
	}
	assertHasRule(t, rep, "GNO-03")
}

func TestGNO03PassesWhenCEIRespected(t *testing.T) {
	src := `package safe
import (
	"chain"
	"chain/banker"
	"gno.land/p/nt/avl/v0"
)
var balances = avl.NewTree()
func Withdraw(cur realm, amount int64) {
	caller := cur.Previous().Address()
	if amount <= 0 {
		panic("bad amount")
	}
	balances.Set(caller.String(), int64(0))
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	b.SendCoins(cur.Address(), caller, chain.Coins{chain.NewCoin("ugnot", amount)})
}
`
	rep, err := AnalyzeSources("gno.land/r/test/safe3", map[string]string{"safe.gno": src})
	if err != nil {
		t.Fatalf("AnalyzeSources failed: %v", err)
	}
	assertNoRule(t, rep, "GNO-03")
}

func TestGNO04UnboundedAVLIteration(t *testing.T) {
	src := `package vuln
import "gno.land/p/nt/avl/v0"
var records = avl.NewTree()
func ListAll() int {
	n := 0
	records.Iterate("", "", func(k string, v any) bool {
		n++
		return false
	})
	return n
}
`
	rep, err := AnalyzeSources("gno.land/r/test/vuln4", map[string]string{"vuln.gno": src})
	if err != nil {
		t.Fatalf("AnalyzeSources failed: %v", err)
	}
	assertHasRule(t, rep, "GNO-04")
}

func TestGNO04BoundedIterationPasses(t *testing.T) {
	src := `package safe
import "gno.land/p/nt/avl/v0"
var records = avl.NewTree()
func ListPage(limit int) int {
	n := 0
	records.Iterate("", "", func(k string, v any) bool {
		if n >= limit {
			return true
		}
		n++
		return false
	})
	return n
}
`
	rep, err := AnalyzeSources("gno.land/r/test/safe4", map[string]string{"safe.gno": src})
	if err != nil {
		t.Fatalf("AnalyzeSources failed: %v", err)
	}
	assertNoRule(t, rep, "GNO-04")
}

func TestGNO05BankerPersistenceAndOriginSend(t *testing.T) {
	src := `package vuln
import (
	"chain/banker"
	"chain/runtime/unsafe"
)
var cachedBanker banker.Banker
func Deposit(cur realm) int64 {
	sent := unsafe.OriginSend()
	cachedBanker = banker.NewBanker(banker.BankerTypeRealmSend, cur)
	return sent.AmountOf("ugnot")
}
`
	rep, err := AnalyzeSources("gno.land/r/test/vuln5", map[string]string{"vuln.gno": src})
	if err != nil {
		t.Fatalf("AnalyzeSources failed: %v", err)
	}
	assertHasRule(t, rep, "GNO-05")
}

func TestGNO06ArithmeticDivByZeroAndMul(t *testing.T) {
	src := `package vuln
func SharePrice(assets int64, shares int64) int64 {
	return (assets * shares) / shares
}
`
	rep, err := AnalyzeSources("gno.land/r/test/vuln6", map[string]string{"vuln.gno": src})
	if err != nil {
		t.Fatalf("AnalyzeSources failed: %v", err)
	}
	assertHasRule(t, rep, "GNO-06")
}

func TestGNO07HardcodedAdminAndSingleStepTransfer(t *testing.T) {
	src := `package vuln
var admin = address("g1edq4dugw0sgat4zxcw9xardvuydqf6cgleuc8p")
func SetAdmin(cur realm, next address) {
	if cur.Previous().Address() != admin {
		panic("unauth")
	}
	admin = next
}
`
	rep, err := AnalyzeSources("gno.land/r/test/vuln7", map[string]string{"vuln.gno": src})
	if err != nil {
		t.Fatalf("AnalyzeSources failed: %v", err)
	}
	assertHasRule(t, rep, "GNO-07")
}

func TestGNO08UnsanitizedRender(t *testing.T) {
	src := `package vuln
import "gno.land/p/nt/ufmt/v0"
func Render(path string) string {
	return ufmt.Sprintf("# Vault %s", path)
}
`
	rep, err := AnalyzeSources("gno.land/r/test/vuln8", map[string]string{"vuln.gno": src})
	if err != nil {
		t.Fatalf("AnalyzeSources failed: %v", err)
	}
	assertHasRule(t, rep, "GNO-08")
}

func TestGNO08SanitizedRenderPasses(t *testing.T) {
	src := `package safe
import (
	"gno.land/p/nt/markdown/sanitize/v0"
	"gno.land/p/nt/ufmt/v0"
)
func Render(path string) string {
	return ufmt.Sprintf("# Vault %s", sanitize.InlineText(path))
}
`
	rep, err := AnalyzeSources("gno.land/r/test/safe8", map[string]string{"safe.gno": src})
	if err != nil {
		t.Fatalf("AnalyzeSources failed: %v", err)
	}
	assertNoRule(t, rep, "GNO-08")
}

func TestSARIFAndAttestationDigestDeterminism(t *testing.T) {
	src := `package demo
import "gno.land/p/nt/ufmt/v0"
func Render(path string) string { return ufmt.Sprintf("%s", path) }
`
	r1, err := AnalyzeSources("gno.land/r/demo/app", map[string]string{"app.gno": src})
	if err != nil {
		t.Fatalf("AnalyzeSources #1 failed: %v", err)
	}
	r2, err := AnalyzeSources("gno.land/r/demo/app", map[string]string{"app.gno": src})
	if err != nil {
		t.Fatalf("AnalyzeSources #2 failed: %v", err)
	}
	if r1.AttestationDigest != r2.AttestationDigest || !strings.HasPrefix(r1.AttestationDigest, "sha256:") {
		t.Fatalf("expected deterministic sha256 digest, got %q vs %q", r1.AttestationDigest, r2.AttestationDigest)
	}
	sarifBytes, err := r1.ToSARIF()
	if err != nil {
		t.Fatalf("ToSARIF failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(sarifBytes, &parsed); err != nil {
		t.Fatalf("invalid SARIF json: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("expected SARIF version 2.1.0, got %v", parsed["version"])
	}
	svg := r1.RenderBadgeSVG()
	if !strings.Contains(svg, "<svg") || !strings.Contains(svg, "CrossCheck") {
		t.Fatalf("expected valid SVG badge, got %q", svg)
	}
}

func assertHasRule(t *testing.T, rep *Report, ruleID string) {
	t.Helper()
	for _, f := range rep.Findings {
		if f.RuleID == ruleID {
			return
		}
	}
	t.Fatalf("expected finding %s, got findings: %+v", ruleID, rep.Findings)
}

func assertNoRule(t *testing.T, rep *Report, ruleID string) {
	t.Helper()
	for _, f := range rep.Findings {
		if f.RuleID == ruleID {
			t.Fatalf("unexpected finding %s: %+v", ruleID, f)
		}
	}
}
