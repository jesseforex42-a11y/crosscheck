package analyzer

// Severity represents a finding's impact tier.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
)

// Verdict is the overall certification outcome for a Gno package/realm.
type Verdict string

const (
	VerdictVerified Verdict = "VERIFIED"
	VerdictWarn     Verdict = "WARN"
	VerdictBlock    Verdict = "BLOCK"
)

// RuleMeta describes one of CrossCheck's 8 Interrealm Phase-3 security detectors.
type RuleMeta struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
}

// Finding represents a concrete vulnerability or invariant risk in a .gno file.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Function    string   `json:"function,omitempty"`
	Snippet     string   `json:"snippet"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation"`
}

// CallEdge captures an interrealm or state-interaction edge for the AST explorer.
type CallEdge struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Kind     string `json:"kind"` // "cross_realm", "banker", "state_write", "auth_check", "unsafe_origin"
	File     string `json:"file"`
	Line     int    `json:"line"`
	Crossing bool   `json:"crossing"`
}

// FileDigest records the canonical SHA-256 hash of each analyzed .gno source file.
type FileDigest struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	Lines  int    `json:"lines"`
}

// Summary aggregates finding counts by severity.
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// Report is the deterministic analysis output suitable for CLI, Web Explorer, and on-chain attestation.
type Report struct {
	Tool              string       `json:"tool"`
	Version           string       `json:"version"`
	Target            string       `json:"target"`
	PackagePath       string       `json:"package_path"`
	Score             int          `json:"score"`
	Verdict           Verdict      `json:"verdict"`
	AttestationDigest string       `json:"attestation_digest"`
	Files             []FileDigest `json:"files"`
	Summary           Summary      `json:"summary"`
	Findings          []Finding    `json:"findings"`
	CallGraph         []CallEdge   `json:"call_graph"`
}

// Catalog returns metadata for all 8 Gno Interrealm Phase-3 detectors.
func Catalog() []RuleMeta {
	return []RuleMeta{
		{
			ID:          "GNO-01",
			Title:       "Confused-Deputy OriginCaller Authentication",
			Severity:    SeverityCritical,
			Category:    "Interrealm Auth",
			Description: "OriginCaller() reads tx.origin across the entire interrealm call chain, allowing a malicious intermediate realm to impersonate the signing EOA.",
			Remediation: "Replace OriginCaller() access control with cur.Previous().Address() on a threaded `cur realm` parameter (or pair tx-level checks with runtime.AssertOriginCall() and cur.Previous().IsUserCall()).",
		},
		{
			ID:          "GNO-02",
			Title:       "Unguarded State-Mutating Crossing Entrypoint",
			Severity:    SeverityCritical,
			Category:    "Access Control",
			Description: "An exported crossing entrypoint mutates shared realm storage without asserting caller identity, ownership, or role authorization.",
			Remediation: "Verify cur.Previous().Address() against an owner/role registry (e.g., ownable.AssertOwnedBy) before mutating privileged realm state.",
		},
		{
			ID:          "GNO-03",
			Title:       "Cross-Realm Reentrancy / CEI Violation",
			Severity:    SeverityHigh,
			Category:    "Reentrancy",
			Description: "Realm state is mutated after an external cross(...) realm call or banker.SendCoins transfer, violating Checks-Effects-Interactions.",
			Remediation: "Apply all state updates (balances, nonces, flags) BEFORE calling external realms via cross(cur) or transferring coins with banker.SendCoins.",
		},
		{
			ID:          "GNO-04",
			Title:       "Unbounded AVL/Slice Iteration Gas-Bomb",
			Severity:    SeverityHigh,
			Category:    "Denial of Service",
			Description: "An exported realm function iterates an avl.Tree or growing slice without a page size / iteration cap, enabling state-growth DoS.",
			Remediation: "Enforce an explicit iteration cap or use gno.land/p/nt/avl/pager/v0 and return true from the Iterate callback once the cap is reached.",
		},
		{
			ID:          "GNO-05",
			Title:       "Banker Coin-Conservation & Capability Safety",
			Severity:    SeverityHigh,
			Category:    "Asset Safety",
			Description: "Unsafe OriginSend() payment handling, unvalidated SendCoins recipient/amount, or persisting a RealmSend banker in package state (irrevocable spending grant).",
			Remediation: "Use banker.NewBanker(banker.BankerTypeOriginSend, cur) inside the function scope, validate recipient & positive amount, and pair OriginSend with runtime.AssertOriginCall().",
		},
		{
			ID:          "GNO-06",
			Title:       "Unchecked Integer Arithmetic / Division-by-Zero",
			Severity:    SeverityMedium,
			Category:    "Arithmetic Safety",
			Description: "User-supplied int64/uint64 amounts are divided, multiplied, or subtracted without zero/bounds/overflow guards.",
			Remediation: "Validate amount > 0, check denominator != 0 before division, check amount <= balance before subtraction, and guard multiplications against int64 overflow.",
		},
		{
			ID:          "GNO-07",
			Title:       "Hardcoded Admin Address or Single-Step Ownership Lock",
			Severity:    SeverityMedium,
			Category:    "Governance",
			Description: "A hardcoded Bech32 address is embedded for admin privileges or ownership transfer lacks a two-step propose/accept handshake.",
			Remediation: "Initialize admin via init(cur realm) / constructor and implement a two-step ProposeOwner -> AcceptOwnership transfer pattern.",
		},
		{
			ID:          "GNO-08",
			Title:       "Unsanitized gnoweb Render Output (Markdown/SVG Injection)",
			Severity:    SeverityLow,
			Category:    "gnoweb Security",
			Description: "Render(path string) interpolates user-controlled state or path strings into Markdown/HTML without sanitization.",
			Remediation: "Import gno.land/p/nt/markdown/sanitize/v0 and sanitize dynamic text with sanitize.InlineText / sanitize.TableCell / sanitize.HTMLEscape.",
		},
	}
}

func ruleByID(id string) RuleMeta {
	for _, r := range Catalog() {
		if r.ID == id {
			return r
		}
	}
	return RuleMeta{ID: id}
}
