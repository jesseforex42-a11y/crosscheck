package gnoast

import (
	"testing"
)

func TestParsePhase3CrossingSyntax(t *testing.T) {
	src := `package vault

import (
	"chain/runtime"
	"gno.land/p/nt/avl/v0"
	"gno.land/r/demo/profile"
)

var balances = avl.NewTree()

func Withdraw(cur realm, amount int64) {
	caller := cur.Previous().Address()
	_ = caller
	profile.SetStringField(cross(cur), "Bio", "ok")
}

func LegacyEntry() {
	crossing()
	runtime.AssertOriginCall()
}
`
	pf, err := ParseSource("vault.gno", "vault.gno", src)
	if err != nil {
		t.Fatalf("ParseSource failed: %v", err)
	}
	if pf.PackageName != "vault" {
		t.Fatalf("expected package vault, got %q", pf.PackageName)
	}
	if pf.Imports["avl"] != "gno.land/p/nt/avl/v0" {
		t.Fatalf("expected versioned alias avl -> gno.land/p/nt/avl/v0, got %+v", pf.Imports)
	}
	if pf.RealmImports["profile"] != "gno.land/r/demo/profile" {
		t.Fatalf("expected realm import profile, got %+v", pf.RealmImports)
	}
	if !pf.CrossingFuncs["Withdraw"] {
		t.Fatalf("expected Withdraw to be detected as crossing func")
	}
	if !pf.CrossingFuncs["LegacyEntry"] {
		t.Fatalf("expected LegacyEntry (crossing()) to be detected as crossing func")
	}
}

func TestPreprocessPreservesLineNumbers(t *testing.T) {
	src := "package demo\n\nfunc Call(cur realm) {\n\tcross target.Ping(cur)\n}\n"
	pf, err := ParseSource("demo.gno", "demo.gno", src)
	if err != nil {
		t.Fatalf("ParseSource failed on prefix cross: %v", err)
	}
	if pf.PreprocessorFix != 1 {
		t.Fatalf("expected 1 preprocessor fix, got %d", pf.PreprocessorFix)
	}
	if got := pf.Snippet(4); got != "cross target.Ping(cur)" {
		t.Fatalf("expected raw line 4 preserved, got %q", got)
	}
}
