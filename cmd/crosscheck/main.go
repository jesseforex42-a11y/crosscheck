package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/alpharail-studio/crosscheck/pkg/analyzer"
	"github.com/alpharail-studio/crosscheck/pkg/fuzzer"
	"github.com/alpharail-studio/crosscheck/pkg/onyx"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "scan":
		runScan(os.Args[2:])
	case "fuzz":
		runFuzz(os.Args[2:])
	case "badge":
		runBadge(os.Args[2:])
	case "onyx-query":
		runOnyxQuery(os.Args[2:])
	case "rules":
		runRules()
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`CrossCheck v0.9.0 — Gno.land Interrealm Phase-3 Security Verifier & Stateful Fuzzer

Usage:
  crosscheck scan       [-format text|json|sarif] [-strict] <dir>
  crosscheck fuzz       [-seed 42] [-iters 250] [-gno-bin gno] [-gno-root DIR] <dir>
  crosscheck badge      [-out badge.svg] <dir>
  crosscheck onyx-query [-rpc URL] [-render PATH] <pkg-path>
  crosscheck rules`)
}

func runScan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	format := fs.String("format", "text", "output format: text, json, sarif")
	strict := fs.Bool("strict", false, "exit non-zero if verdict is BLOCK")
	_ = fs.Parse(args)

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "error: missing target directory")
		os.Exit(2)
	}
	target := fs.Arg(0)

	rep, err := analyzer.AnalyzeDir(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan error: %v\n", err)
		os.Exit(1)
	}

	switch strings.ToLower(*format) {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	case "sarif":
		b, err := rep.ToSARIF()
		if err != nil {
			fmt.Fprintf(os.Stderr, "sarif error: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(string(b))
	default:
		printTextReport(rep)
	}

	if *strict && rep.Verdict == analyzer.VerdictBlock {
		os.Exit(3)
	}
}

func runFuzz(args []string) {
	fs := flag.NewFlagSet("fuzz", flag.ExitOnError)
	seed := fs.Uint64("seed", 42, "deterministic PRNG seed")
	iters := fs.Int("iters", 250, "number of stateful action steps")
	gnoBin := fs.String("gno-bin", "", "optional path to gno binary to also execute `gno test -v`")
	gnoRoot := fs.String("gno-root", "", "optional Gno source root (-root-dir)")
	asJSON := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args)

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "error: missing target directory")
		os.Exit(2)
	}
	target := fs.Arg(0)

	rep, err := analyzer.AnalyzeDir(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "analyze error: %v\n", err)
		os.Exit(1)
	}
	fr := fuzzer.RunStatefulFuzz(rep, *seed, *iters)

	if *gnoBin != "" {
		cases, out, gerr := fuzzer.RunGnoTestHarness(*gnoBin, *gnoRoot, target)
		fr.GnoTests = cases
		fr.GnoTestOutput = out
		if gerr != nil {
			fr.Passed = false
		}
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(fr)
		return
	}

	status := "PASS"
	if !fr.Passed {
		status = "FAIL"
	}
	fmt.Printf("CrossCheck Stateful Fuzzer [%s] — target=%s seed=%d steps=%d invariants=%d failures=%d\n",
		status, fr.Target, fr.Seed, fr.Iterations, fr.InvariantsChecked, len(fr.Failures))
	for _, f := range fr.Failures {
		fmt.Printf("  [!] %s (%s) at step %d: %s\n", f.Invariant, f.RuleID, f.Step, f.Details)
		fmt.Printf("      Replay trace: %s\n", strings.Join(f.Counterexample, " -> "))
	}
	if len(fr.GnoTests) > 0 {
		fmt.Printf("  GnoVM tests executed: %d\n", len(fr.GnoTests))
		for _, tc := range fr.GnoTests {
			mark := "PASS"
			if !tc.Passed {
				mark = "FAIL"
			}
			fmt.Printf("    [%s] %s (gas=%d)\n", mark, tc.Name, tc.Gas)
		}
	}
}

func runBadge(args []string) {
	fs := flag.NewFlagSet("badge", flag.ExitOnError)
	outFile := fs.String("out", "", "optional file path to write SVG badge")
	_ = fs.Parse(args)

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "error: missing target directory")
		os.Exit(2)
	}
	rep, err := analyzer.AnalyzeDir(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "badge error: %v\n", err)
		os.Exit(1)
	}
	svg := rep.RenderBadgeSVG()
	if *outFile != "" {
		if err := os.WriteFile(*outFile, []byte(svg), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Wrote SVG trust badge (%s %d/100) to %s\n", rep.Verdict, rep.Score, *outFile)
		return
	}
	fmt.Println(svg)
}

func runOnyxQuery(args []string) {
	fs := flag.NewFlagSet("onyx-query", flag.ExitOnError)
	rpcURL := fs.String("rpc", onyx.DefaultRPC, "Gno.land RPC URL")
	renderPath := fs.String("render", "", "optional Render(path) query path")
	_ = fs.Parse(args)

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "error: missing realm package path (e.g. gno.land/r/sys/users)")
		os.Exit(2)
	}
	client := onyx.NewClient(*rpcURL)
	out, err := client.QRender(fs.Arg(0), *renderPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "onyx query error: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(out)
}

func runRules() {
	for _, r := range analyzer.Catalog() {
		fmt.Printf("%-6s [%-8s] %-46s (%s)\n", r.ID, r.Severity, r.Title, r.Category)
	}
}

func printTextReport(rep *analyzer.Report) {
	fmt.Printf("CrossCheck v%s — Gno Interrealm Phase-3 Security Report\n", rep.Version)
	fmt.Printf("Package : %s\n", rep.PackagePath)
	fmt.Printf("Verdict : %s (%d/100)\n", rep.Verdict, rep.Score)
	fmt.Printf("Digest  : %s\n", rep.AttestationDigest)
	fmt.Printf("Summary : %d CRITICAL | %d HIGH | %d MEDIUM | %d LOW (total=%d)\n\n",
		rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, rep.Summary.Low, rep.Summary.Total)

	if len(rep.Findings) == 0 {
		fmt.Println("No Interrealm Phase-3 vulnerabilities detected. Ready for on-chain attestation.")
		return
	}
	for _, f := range rep.Findings {
		fmt.Printf("[%s] %s %s (%s:%d in %s)\n", f.Severity, f.RuleID, f.Title, f.File, f.Line, f.Function)
		fmt.Printf("  Code: %s\n", f.Snippet)
		fmt.Printf("  Why : %s\n", f.Message)
		fmt.Printf("  Fix : %s\n\n", f.Remediation)
	}
}
