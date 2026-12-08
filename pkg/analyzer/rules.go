package analyzer

import (
	"fmt"
	"go/ast"
	"go/token"
	"regexp"
	"strings"

	"github.com/alpharail-studio/crosscheck/pkg/gnoast"
)

var (
	bech32AddrRe = regexp.MustCompile(`\bg1[a-z0-9]{38}\b`)
)

// analyzeParsedFile runs all 8 Gno Interrealm Phase-3 detectors over a single parsed file.
func analyzeParsedFile(pf *gnoast.ParsedFile, globalVars map[string]bool, hasTwoStepOwner bool) ([]Finding, []CallEdge) {
	var findings []Finding
	var edges []CallEdge

	// GNO-05c (package-level banker persistence) & GNO-07a (hardcoded admin address in package vars/consts)
	findings = append(findings, checkPackageLevelDecls(pf)...)

	for _, decl := range pf.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		fnName := fn.Name.Name
		if fn.Recv != nil && len(fn.Recv.List) > 0 {
			fnName = exprString(fn.Recv.List[0].Type) + "." + fnName
		}
		isCrossing := gnoast.IsCrossingFunc(fn)
		isExported := ast.IsExported(fn.Name.Name)

		// Collect call graph edges for this function.
		edges = append(edges, collectCallEdges(pf, fn, fnName, isCrossing, globalVars)...)

		// GNO-01: Confused-deputy OriginCaller() authentication
		findings = append(findings, checkGNO01OriginCaller(pf, fn, fnName)...)

		// GNO-02: Unguarded state-mutating crossing entrypoint
		if isExported && isCrossing {
			findings = append(findings, checkGNO02UnguardedCrossing(pf, fn, fnName, globalVars)...)
		}

		// GNO-03: Cross-realm Reentrancy / CEI Violation
		findings = append(findings, checkGNO03ReentrancyCEI(pf, fn, fnName, globalVars)...)

		// GNO-04: Unbounded avl.Tree.Iterate / slice loop gas-bomb
		if isExported {
			findings = append(findings, checkGNO04UnboundedIteration(pf, fn, fnName, globalVars)...)
		}

		// GNO-05: Banker coin-conservation / OriginSend / SendCoins validation
		findings = append(findings, checkGNO05BankerSafety(pf, fn, fnName, globalVars)...)

		// GNO-06: Unchecked arithmetic overflow/underflow or division-by-zero
		if isExported && fn.Name.Name != "Render" {
			findings = append(findings, checkGNO06Arithmetic(pf, fn, fnName)...)
		}

		// GNO-07b: Hardcoded admin comparisons or single-step ownership transfer
		findings = append(findings, checkGNO07Governance(pf, fn, fnName, hasTwoStepOwner)...)

		// GNO-08: Unsanitized Render(path string) string output
		if fn.Name.Name == "Render" && isExported {
			findings = append(findings, checkGNO08RenderSanitization(pf, fn, fnName)...)
		}
	}

	return findings, edges
}

func makeFinding(pf *gnoast.ParsedFile, ruleID, fnName string, node ast.Node, msg string) Finding {
	meta := ruleByID(ruleID)
	line := pf.LineOf(node)
	return Finding{
		RuleID:      meta.ID,
		Title:       meta.Title,
		Severity:    meta.Severity,
		File:        pf.RelPath,
		Line:        line,
		Function:    fnName,
		Snippet:     pf.Snippet(line),
		Message:     msg,
		Remediation: meta.Remediation,
	}
}

func checkPackageLevelDecls(pf *gnoast.ParsedFile) []Finding {
	var out []Finding
	for _, decl := range pf.AST.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || (gd.Tok != token.VAR && gd.Tok != token.CONST) {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				lname := strings.ToLower(name.Name)
				var valExpr ast.Expr
				if i < len(vs.Values) {
					valExpr = vs.Values[i]
				}
				// GNO-05: Persisting banker.Banker in package-level variable
				if vs.Type != nil && strings.Contains(exprString(vs.Type), "banker.Banker") {
					out = append(out, makeFinding(pf, "GNO-05", "<package>", vs,
						fmt.Sprintf("Package-level variable %q persists a banker.Banker capability across transactions (irrevocable spend authority).", name.Name)))
				}
				if valExpr != nil && strings.Contains(exprString(valExpr), "NewBanker(") && !strings.Contains(exprString(valExpr), "BankerTypeReadonly") {
					out = append(out, makeFinding(pf, "GNO-05", "<package>", vs,
						fmt.Sprintf("Package-level variable %q stores a minted banker handle; mint bankers inside function scope instead.", name.Name)))
				}

				// GNO-07: Hardcoded Bech32 address for privileged role
				if valExpr != nil {
					valStr := exprString(valExpr)
					if bech32AddrRe.MatchString(valStr) &&
						(strings.Contains(lname, "admin") || strings.Contains(lname, "owner") ||
							strings.Contains(lname, "treasury") || strings.Contains(lname, "operator") ||
							strings.Contains(lname, "gov") || strings.Contains(lname, "fee")) {
						out = append(out, makeFinding(pf, "GNO-07", "<package>", vs,
							fmt.Sprintf("Privileged role %q is initialized with a hardcoded Bech32 address; initialize dynamically via init(cur realm) with two-step rotation.", name.Name)))
					}
				}
			}
		}
	}
	return out
}

func checkGNO01OriginCaller(pf *gnoast.ParsedFile, fn *ast.FuncDecl, fnName string) []Finding {
	var out []Finding
	hasAssertOrigin := bodyContainsCall(fn.Body, "AssertOriginCall")
	hasIsUserCall := bodyContainsCall(fn.Body, "IsUserCall")

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		callee := callName(call)
		if callee == "OriginCaller" || strings.HasSuffix(callee, ".OriginCaller") {
			// If explicitly guarded with BOTH AssertOriginCall() and IsUserCall(), treat as safe tx-origin assertion.
			if hasAssertOrigin && hasIsUserCall {
				return true
			}
			out = append(out, makeFinding(pf, "GNO-01", fnName, call,
				fmt.Sprintf("Call to %s() in %s exposes the realm to confused-deputy phishing across interrealm calls; use cur.Previous().Address().", callee, fnName)))
		}
		return true
	})
	return out
}

func checkGNO02UnguardedCrossing(pf *gnoast.ParsedFile, fn *ast.FuncDecl, fnName string, globalVars map[string]bool) []Finding {
	if isReadOnlyName(fn.Name.Name) {
		return nil
	}
	// Does this crossing function mutate package state?
	firstMut := findFirstStateMutation(fn.Body, globalVars)
	if firstMut == nil {
		return nil
	}
	// Check if there is any caller identity check or access guard.
	if hasAccessControlGuard(fn.Body) {
		return nil
	}
	// Check if caller identity is used strictly for self-scoped state (e.g. Deposit/Withdraw keyed by cur.Previous().Address()).
	if usesPreviousRealmSelfScoped(fn.Body) {
		return nil
	}
	return []Finding{
		makeFinding(pf, "GNO-02", fnName, fn,
			fmt.Sprintf("Exported crossing entrypoint %s mutates package state without any caller identity or ownership check (cur.Previous().Address()).", fnName)),
	}
}

func checkGNO03ReentrancyCEI(pf *gnoast.ParsedFile, fn *ast.FuncDecl, fnName string, globalVars map[string]bool) []Finding {
	var out []Finding
	var firstExtNode ast.Node
	var firstExtDesc string

	for _, stmt := range fn.Body.List {
		// Check if an external interaction happens in this statement.
		if extNode, extDesc := findExternalInteraction(stmt, pf.RealmImports); extNode != nil && firstExtNode == nil {
			firstExtNode = extNode
			firstExtDesc = extDesc
			continue
		}
		// If we already executed an external interaction earlier in the function,
		// any subsequent package-level state mutation violates Checks-Effects-Interactions.
		if firstExtNode != nil {
			if mutNode := findFirstStateMutation(stmt, globalVars); mutNode != nil {
				out = append(out, makeFinding(pf, "GNO-03", fnName, mutNode,
					fmt.Sprintf("State mutation in %s occurs AFTER external interaction (%s at line %d), violating Checks-Effects-Interactions (reentrancy risk).",
						fnName, firstExtDesc, pf.LineOf(firstExtNode))))
				break
			}
		}
	}
	return out
}

func checkGNO04UnboundedIteration(pf *gnoast.ParsedFile, fn *ast.FuncDecl, fnName string, globalVars map[string]bool) []Finding {
	var out []Finding
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if sel.Sel.Name != "Iterate" && sel.Sel.Name != "ReverseIterate" {
				return true
			}
			// Inspect callback argument (usually the last arg).
			if len(node.Args) == 0 {
				return true
			}
			cb, ok := node.Args[len(node.Args)-1].(*ast.FuncLit)
			if !ok {
				return true
			}
			if !callbackHasEarlyStop(cb) {
				out = append(out, makeFinding(pf, "GNO-04", fnName, node,
					fmt.Sprintf("Unbounded %s() callback in %s never returns true for pagination/cap, creating a state-growth gas-bomb.", sel.Sel.Name, fnName)))
			}
		case *ast.RangeStmt:
			if ident, ok := node.X.(*ast.Ident); ok && globalVars[ident.Name] {
				if !loopHasBound(node.Body) {
					out = append(out, makeFinding(pf, "GNO-04", fnName, node,
						fmt.Sprintf("Unbounded range loop over package-level collection %q in %s lacks an explicit iteration cap.", ident.Name, fnName)))
				}
			}
		}
		return true
	})
	return out
}

func checkGNO05BankerSafety(pf *gnoast.ParsedFile, fn *ast.FuncDecl, fnName string, globalVars map[string]bool) []Finding {
	var out []Finding
	hasAssertOrigin := bodyContainsCall(fn.Body, "AssertOriginCall")
	hasAmountValidation := bodyChecksPositiveAmount(fn.Body)
	hasRecipientCheck := bodyChecksRecipient(fn.Body)

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			callee := callName(node)
			// (a) OriginSend() without AssertOriginCall() or amount check
			if callee == "OriginSend" || strings.HasSuffix(callee, ".OriginSend") {
				if !hasAssertOrigin {
					out = append(out, makeFinding(pf, "GNO-05", fnName, node,
						fmt.Sprintf("%s() used in %s without runtime.AssertOriginCall(); intermediate realms can siphon or reuse the shared coin envelope.", callee, fnName)))
				}
			}
			// (b) SendCoins(from, to, amt) validation
			if strings.HasSuffix(callee, ".SendCoins") && len(node.Args) == 3 {
				toExpr := exprString(node.Args[1])
				// Flag if recipient is a raw function parameter and never validated, or no positive amount check exists
				if isFuncParam(fn, toExpr) && !hasRecipientCheck {
					out = append(out, makeFinding(pf, "GNO-05", fnName, node,
						fmt.Sprintf("SendCoins recipient %q in %s is user-supplied without empty/validity address verification.", toExpr, fnName)))
				}
				if !hasAmountValidation {
					out = append(out, makeFinding(pf, "GNO-05", fnName, node,
						fmt.Sprintf("SendCoins in %s executes without a verified positive-amount / coin-conservation guard.", fnName)))
				}
			}
		case *ast.AssignStmt:
			// (c) Storing a minted banker in a package-level var inside a function
			for i, lhs := range node.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && globalVars[id.Name] && i < len(node.Rhs) {
					rhs := exprString(node.Rhs[i])
					if strings.Contains(rhs, "NewBanker(") && !strings.Contains(rhs, "BankerTypeReadonly") {
						out = append(out, makeFinding(pf, "GNO-05", fnName, node,
							fmt.Sprintf("Persisting minted banker into package variable %q grants irrevocable spending authority across transactions.", id.Name)))
					}
				}
			}
		}
		return true
	})
	return out
}

func checkGNO06Arithmetic(pf *gnoast.ParsedFile, fn *ast.FuncDecl, fnName string) []Finding {
	intParams := extractIntParams(fn)
	if len(intParams) == 0 {
		return nil
	}

	var out []Finding
	checkedZero := collectZeroGuardedIdents(fn.Body)
	checkedPositive := collectPositiveGuardedIdents(fn.Body)
	checkedOverflow := bodyHasOverflowGuard(fn.Body)
	reportedDiv := false
	reportedMul := false

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		bin, ok := n.(*ast.BinaryExpr)
		if !ok {
			return true
		}
		switch bin.Op {
		case token.QUO, token.REM:
			if !reportedDiv {
				if id, ok := bin.Y.(*ast.Ident); ok && intParams[id.Name] && !checkedZero[id.Name] && !checkedPositive[id.Name] {
					reportedDiv = true
					out = append(out, makeFinding(pf, "GNO-06", fnName, bin,
						fmt.Sprintf("Division/modulo by user-supplied parameter %q in %s without a zero check (division-by-zero panic).", id.Name, fnName)))
				}
			}
		case token.MUL:
			if !reportedMul && !checkedOverflow {
				lhsParam := identIfIn(bin.X, intParams)
				rhsParam := identIfIn(bin.Y, intParams)
				if lhsParam != "" || rhsParam != "" {
					target := lhsParam
					if target == "" {
						target = rhsParam
					}
					// Only flag if there is no overflow guard AND multiplication involves a user amount/rate/shares param
					if !checkedPositive[target] || (lhsParam != "" && rhsParam != "") {
						reportedMul = true
						out = append(out, makeFinding(pf, "GNO-06", fnName, bin,
							fmt.Sprintf("Unchecked integer multiplication involving user-supplied parameter %q in %s risks int64/uint64 overflow.", target, fnName)))
					}
				}
			}
		case token.SUB:
			// Flag direct subtraction of an unguarded user-supplied int param from a balance/supply without `<= 0` check
			if id, ok := bin.Y.(*ast.Ident); ok && intParams[id.Name] && !checkedPositive[id.Name] {
				if strings.Contains(strings.ToLower(exprString(bin.X)), "bal") ||
					strings.Contains(strings.ToLower(exprString(bin.X)), "total") ||
					strings.Contains(strings.ToLower(exprString(bin.X)), "supply") {
					out = append(out, makeFinding(pf, "GNO-06", fnName, bin,
						fmt.Sprintf("Subtraction of unvalidated user parameter %q from %s risks negative-amount minting or underflow.", id.Name, exprString(bin.X))))
				}
			}
		}
		return true
	})
	return out
}

func checkGNO07Governance(pf *gnoast.ParsedFile, fn *ast.FuncDecl, fnName string, hasTwoStepOwner bool) []Finding {
	var out []Finding
	lname := strings.ToLower(fn.Name.Name)

	// (a) Hardcoded Bech32 address inside function body for auth comparison
	// (ignore package path strings like "gno.land/r/g1.../pkg").
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		if strings.Contains(lit.Value, "gno.land/") {
			return true
		}
		if bech32AddrRe.MatchString(lit.Value) {
			out = append(out, makeFinding(pf, "GNO-07", fnName, lit,
				fmt.Sprintf("Hardcoded Bech32 address %s in %s creates a rigid non-rotatable admin/authority lock.", lit.Value, fnName)))
		}
		return true
	})

	// (b) Single-step ownership/admin transfer without two-step propose/accept pattern
	if !hasTwoStepOwner && ast.IsExported(fn.Name.Name) &&
		(lname == "setowner" || lname == "setadmin" || lname == "transferownership" || lname == "changeadmin") {
		out = append(out, makeFinding(pf, "GNO-07", fnName, fn,
			fmt.Sprintf("Single-step admin transfer %s overwrites owner immediately without a two-step Propose/Accept handshake.", fnName)))
	}
	return out
}

func checkGNO08RenderSanitization(pf *gnoast.ParsedFile, fn *ast.FuncDecl, fnName string) []Finding {
	if pf.HasSanitizePkg {
		return nil
	}
	// Also allow explicit local sanitizer helpers (sanitize*, escapeHTML*, escapeMD*)
	if bodyContainsCallPrefix(fn.Body, "sanitize") || bodyContainsCallPrefix(fn.Body, "escape") {
		return nil
	}
	// Check if Render interpolates dynamic values (Sprintf, WriteString, or binary + with non-literal).
	dynamicRender := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			c := callName(node)
			if strings.HasSuffix(c, ".Sprintf") || strings.HasSuffix(c, ".WriteString") {
				dynamicRender = true
				return false
			}
		case *ast.BinaryExpr:
			if node.Op == token.ADD {
				_, xLit := node.X.(*ast.BasicLit)
				_, yLit := node.Y.(*ast.BasicLit)
				if !xLit || !yLit {
					dynamicRender = true
					return false
				}
			}
		}
		return true
	})
	if !dynamicRender {
		return nil
	}
	return []Finding{
		makeFinding(pf, "GNO-08", fnName, fn,
			"Render(path string) interpolates dynamic content into gnoweb Markdown/SVG without importing gno.land/p/nt/markdown/sanitize/v0 or escaping user strings."),
	}
}

func collectCallEdges(pf *gnoast.ParsedFile, fn *ast.FuncDecl, fnName string, isCrossing bool, globalVars map[string]bool) []CallEdge {
	var edges []CallEdge
	seen := make(map[string]bool)
	add := func(to, kind string, node ast.Node) {
		key := fnName + "|" + to + "|" + kind
		if seen[key] {
			return
		}
		seen[key] = true
		edges = append(edges, CallEdge{
			From:     fnName,
			To:       to,
			Kind:     kind,
			File:     pf.RelPath,
			Line:     pf.LineOf(node),
			Crossing: isCrossing,
		})
	}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			callee := callName(node)
			if callee == "OriginCaller" || strings.HasSuffix(callee, ".OriginCaller") {
				add(callee, "unsafe_origin", node)
			} else if strings.Contains(callee, "Previous") || strings.Contains(callee, "AssertOwnedBy") || strings.Contains(callee, "AssertOriginCall") {
				add(callee, "auth_check", node)
			} else if strings.HasSuffix(callee, ".SendCoins") || strings.HasSuffix(callee, ".NewBanker") || strings.HasSuffix(callee, ".OriginSend") {
				add(callee, "banker", node)
			} else if isCrossRealmCall(node, pf.RealmImports) {
				add(callee, "cross_realm", node)
			} else if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && globalVars[id.Name] && (sel.Sel.Name == "Set" || sel.Sel.Name == "Remove") {
					add(id.Name+"."+sel.Sel.Name, "state_write", node)
				}
			}
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				if root := rootIdent(lhs); root != "" && globalVars[root] {
					add(root, "state_write", node)
				}
			}
		}
		return true
	})
	return edges
}

// --- AST helper utilities ---

func callName(c *ast.CallExpr) string {
	switch f := c.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return exprString(f.X) + "." + f.Sel.Name
	default:
		return exprString(c.Fun)
	}
}

func exprString(e ast.Expr) string {
	switch v := e.(type) {
	case nil:
		return ""
	case *ast.Ident:
		return v.Name
	case *ast.BasicLit:
		return v.Value
	case *ast.SelectorExpr:
		return exprString(v.X) + "." + v.Sel.Name
	case *ast.StarExpr:
		return "*" + exprString(v.X)
	case *ast.IndexExpr:
		return exprString(v.X) + "[" + exprString(v.Index) + "]"
	case *ast.CallExpr:
		var args []string
		for _, a := range v.Args {
			args = append(args, exprString(a))
		}
		return exprString(v.Fun) + "(" + strings.Join(args, ", ") + ")"
	case *ast.BinaryExpr:
		return exprString(v.X) + " " + v.Op.String() + " " + exprString(v.Y)
	case *ast.UnaryExpr:
		return v.Op.String() + exprString(v.X)
	case *ast.ParenExpr:
		return "(" + exprString(v.X) + ")"
	default:
		return ""
	}
}

func rootIdent(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.IndexExpr:
		return rootIdent(v.X)
	case *ast.SelectorExpr:
		return rootIdent(v.X)
	default:
		return ""
	}
}

func isReadOnlyName(name string) bool {
	prefixes := []string{"Get", "Is", "Has", "List", "Count", "Render", "Balance", "Total", "Query", "View", "Verify", "Format"}
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func bodyContainsCall(node ast.Node, targetSuffix string) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			c := callName(call)
			if c == targetSuffix || strings.HasSuffix(c, "."+targetSuffix) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func bodyContainsCallPrefix(node ast.Node, prefix string) bool {
	found := false
	lp := strings.ToLower(prefix)
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			c := strings.ToLower(callName(call))
			parts := strings.Split(c, ".")
			last := parts[len(parts)-1]
			if strings.HasPrefix(last, lp) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func hasAccessControlGuard(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch node := n.(type) {
		case *ast.CallExpr:
			c := strings.ToLower(callName(node))
			if strings.Contains(c, "assertownedby") || strings.Contains(c, "assertcaller") ||
				strings.Contains(c, "assertadmin") || strings.Contains(c, "assertauditor") ||
				strings.Contains(c, "requireowner") || strings.Contains(c, "requireadmin") ||
				strings.Contains(c, "requireauth") || strings.Contains(c, "assertorigincall") ||
				strings.Contains(c, "ownedby") {
				found = true
				return false
			}
		case *ast.IfStmt:
			cond := strings.ToLower(exprString(node.Cond))
			if (strings.Contains(cond, "caller") || strings.Contains(cond, "sender") || strings.Contains(cond, "prev")) &&
				(strings.Contains(cond, "owner") || strings.Contains(cond, "admin") ||
					strings.Contains(cond, "auditor") || strings.Contains(cond, "allowed") ||
					strings.Contains(cond, "authorized") || strings.Contains(cond, "pending") ||
					strings.Contains(cond, "creator")) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func usesPreviousRealmSelfScoped(body *ast.BlockStmt) bool {
	// If the function extracts caller via cur.Previous() or PreviousRealm() and uses it as a key/owner
	// (e.g. Deposit, Withdraw, ChallengeAudit where any caller may act on their own balance/record).
	hasPrev := false
	usedInState := false
	callerVar := ""
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for i, rhs := range node.Rhs {
				rs := exprString(rhs)
				if strings.Contains(rs, ".Previous()") || strings.Contains(rs, "PreviousRealm()") {
					hasPrev = true
					if i < len(node.Lhs) {
						callerVar = exprString(node.Lhs[i])
					}
				}
			}
		case *ast.CallExpr:
			if hasPrev && callerVar != "" {
				for _, arg := range node.Args {
					if strings.Contains(exprString(arg), callerVar) {
						usedInState = true
					}
				}
			}
		}
		return true
	})
	return hasPrev && usedInState
}

func findFirstStateMutation(node ast.Node, globalVars map[string]bool) ast.Node {
	var found ast.Node
	ast.Inspect(node, func(n ast.Node) bool {
		if found != nil {
			return false
		}
		switch v := n.(type) {
		case *ast.AssignStmt:
			if v.Tok == token.DEFINE {
				return true
			}
			for _, lhs := range v.Lhs {
				if root := rootIdent(lhs); root != "" && globalVars[root] {
					found = v
					return false
				}
			}
		case *ast.IncDecStmt:
			if root := rootIdent(v.X); root != "" && globalVars[root] {
				found = v
				return false
			}
		case *ast.CallExpr:
			if sel, ok := v.Fun.(*ast.SelectorExpr); ok {
				if root := rootIdent(sel.X); root != "" && globalVars[root] {
					if sel.Sel.Name == "Set" || sel.Sel.Name == "Remove" || sel.Sel.Name == "Append" || sel.Sel.Name == "Delete" {
						found = v
						return false
					}
				}
			}
		}
		return true
	})
	return found
}

func isCrossRealmCall(call *ast.CallExpr, realmImports map[string]string) bool {
	callee := callName(call)
	if strings.HasPrefix(callee, "__gno_cross__") {
		return true
	}
	for _, arg := range call.Args {
		s := exprString(arg)
		if s == "cross" || strings.HasPrefix(s, "cross(") {
			return true
		}
	}
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok {
			if _, isRealm := realmImports[id.Name]; isRealm {
				return true
			}
		}
	}
	return false
}

func findExternalInteraction(node ast.Node, realmImports map[string]string) (ast.Node, string) {
	var found ast.Node
	var desc string
	ast.Inspect(node, func(n ast.Node) bool {
		if found != nil {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		callee := callName(call)
		if isCrossRealmCall(call, realmImports) {
			found = call
			desc = "cross-realm call " + callee
			return false
		}
		if strings.HasSuffix(callee, ".SendCoins") {
			found = call
			desc = "banker transfer " + callee
			return false
		}
		return true
	})
	return found, desc
}

func callbackHasEarlyStop(cb *ast.FuncLit) bool {
	early := false
	ast.Inspect(cb.Body, func(n ast.Node) bool {
		if early {
			return false
		}
		ret, ok := n.(*ast.ReturnStmt)
		if !ok {
			return true
		}
		for _, r := range ret.Results {
			if id, ok := r.(*ast.Ident); ok && id.Name == "true" {
				early = true
				return false
			}
			// Returning a boolean variable/expression like `return count >= limit`
			if _, isIdent := r.(*ast.Ident); !isIdent {
				early = true
				return false
			}
		}
		return true
	})
	return early
}

func loopHasBound(body *ast.BlockStmt) bool {
	bounded := false
	ast.Inspect(body, func(n ast.Node) bool {
		if bounded {
			return false
		}
		switch v := n.(type) {
		case *ast.BranchStmt:
			if v.Tok == token.BREAK {
				bounded = true
				return false
			}
		case *ast.ReturnStmt:
			bounded = true
			return false
		}
		return true
	})
	return bounded
}

func bodyChecksPositiveAmount(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if bin, ok := n.(*ast.BinaryExpr); ok {
			s := exprString(bin)
			if (bin.Op == token.LEQ || bin.Op == token.LSS || bin.Op == token.GTR || bin.Op == token.GEQ) &&
				(strings.Contains(s, "0") || strings.Contains(strings.ToLower(s), "bal") || strings.Contains(strings.ToLower(s), "amt") || strings.Contains(strings.ToLower(s), "amount")) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func bodyChecksRecipient(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch v := n.(type) {
		case *ast.CallExpr:
			if strings.HasSuffix(callName(v), ".IsValid") {
				found = true
				return false
			}
		case *ast.BinaryExpr:
			s := exprString(v)
			if (v.Op == token.EQL || v.Op == token.NEQ) && strings.Contains(s, `""`) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func isFuncParam(fn *ast.FuncDecl, ident string) bool {
	if fn.Type == nil || fn.Type.Params == nil {
		return false
	}
	for _, field := range fn.Type.Params.List {
		for _, name := range field.Names {
			if name.Name == ident {
				return true
			}
		}
	}
	return false
}

func extractIntParams(fn *ast.FuncDecl) map[string]bool {
	out := make(map[string]bool)
	if fn.Type == nil || fn.Type.Params == nil {
		return out
	}
	for _, field := range fn.Type.Params.List {
		t := exprString(field.Type)
		if t == "int64" || t == "uint64" || t == "int" || t == "uint" || t == "int32" || t == "uint32" {
			for _, name := range field.Names {
				out[name.Name] = true
			}
		}
	}
	return out
}

func collectZeroGuardedIdents(body *ast.BlockStmt) map[string]bool {
	out := make(map[string]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		bin, ok := n.(*ast.BinaryExpr)
		if !ok {
			return true
		}
		if bin.Op == token.EQL || bin.Op == token.NEQ || bin.Op == token.LEQ || bin.Op == token.LSS || bin.Op == token.GTR {
			if id, ok := bin.X.(*ast.Ident); ok && exprString(bin.Y) == "0" {
				out[id.Name] = true
			}
			if id, ok := bin.Y.(*ast.Ident); ok && exprString(bin.X) == "0" {
				out[id.Name] = true
			}
		}
		return true
	})
	return out
}

func collectPositiveGuardedIdents(body *ast.BlockStmt) map[string]bool {
	out := make(map[string]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		bin, ok := n.(*ast.BinaryExpr)
		if !ok {
			return true
		}
		if bin.Op == token.LEQ || bin.Op == token.LSS || bin.Op == token.GTR || bin.Op == token.GEQ {
			if id, ok := bin.X.(*ast.Ident); ok && exprString(bin.Y) == "0" {
				out[id.Name] = true
			}
		}
		return true
	})
	return out
}

func bodyHasOverflowGuard(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch v := n.(type) {
		case *ast.SelectorExpr:
			if strings.Contains(v.Sel.Name, "MaxInt") || strings.Contains(v.Sel.Name, "MaxUint") {
				found = true
				return false
			}
		case *ast.CallExpr:
			c := strings.ToLower(callName(v))
			if strings.Contains(c, "safemul") || strings.Contains(c, "safeadd") || strings.Contains(c, "safesub") || strings.Contains(c, "checkedmul") {
				found = true
				return false
			}
		case *ast.BinaryExpr:
			// Common overflow pattern: `a > max / b`
			if v.Op == token.GTR || v.Op == token.GEQ {
				if rhs, ok := v.Y.(*ast.BinaryExpr); ok && rhs.Op == token.QUO {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func identIfIn(e ast.Expr, set map[string]bool) string {
	if id, ok := e.(*ast.Ident); ok && set[id.Name] {
		return id.Name
	}
	return ""
}
