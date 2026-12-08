package analyzer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/alpharail-studio/crosscheck/pkg/gnoast"
)

const (
	ToolName    = "CrossCheck"
	ToolVersion = "0.9.0"
)

// AnalyzeDir scans all non-test .gno files in targetDir and produces a deterministic Report.
func AnalyzeDir(targetDir string) (*Report, error) {
	absTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return nil, err
	}

	var gnoFiles []string
	err = filepath.WalkDir(absTarget, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".gno") && !strings.HasSuffix(d.Name(), "_test.gno") && !strings.HasSuffix(d.Name(), "_filetest.gno") {
			gnoFiles = append(gnoFiles, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(gnoFiles)

	pkgPath := detectGnoModulePath(absTarget)
	if pkgPath == "" {
		pkgPath = filepath.Base(absTarget)
	}

	var parsed []*gnoast.ParsedFile
	var digests []FileDigest
	for _, path := range gnoFiles {
		pf, perr := gnoast.ParseFile(path, absTarget)
		if perr != nil {
			return nil, fmt.Errorf("parse %s: %w", path, perr)
		}
		parsed = append(parsed, pf)
		sum := sha256.Sum256([]byte(pf.RawSource))
		digests = append(digests, FileDigest{
			File:   pf.RelPath,
			SHA256: hex.EncodeToString(sum[:]),
			Lines:  len(pf.Lines),
		})
	}

	return analyzeFiles(targetDir, pkgPath, parsed, digests), nil
}

// AnalyzeSources analyzes an in-memory map of filename -> .gno source (great for tests & API).
func AnalyzeSources(pkgPath string, sources map[string]string) (*Report, error) {
	keys := make([]string, 0, len(sources))
	for k := range sources {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var parsed []*gnoast.ParsedFile
	var digests []FileDigest
	for _, name := range keys {
		src := sources[name]
		pf, err := gnoast.ParseSource(name, name, src)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		parsed = append(parsed, pf)
		sum := sha256.Sum256([]byte(src))
		digests = append(digests, FileDigest{
			File:   name,
			SHA256: hex.EncodeToString(sum[:]),
			Lines:  len(pf.Lines),
		})
	}
	return analyzeFiles(pkgPath, pkgPath, parsed, digests), nil
}

func analyzeFiles(target, pkgPath string, files []*gnoast.ParsedFile, digests []FileDigest) *Report {
	globalVars := make(map[string]bool)
	hasTwoStepOwner := false

	for _, pf := range files {
		for _, decl := range pf.AST.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				if d.Tok == token.VAR {
					for _, spec := range d.Specs {
						if vs, ok := spec.(*ast.ValueSpec); ok {
							for _, name := range vs.Names {
								globalVars[name.Name] = true
								if strings.Contains(strings.ToLower(name.Name), "pendingowner") ||
									strings.Contains(strings.ToLower(name.Name), "pendingadmin") {
									hasTwoStepOwner = true
								}
							}
						}
					}
				}
			case *ast.FuncDecl:
				ln := strings.ToLower(d.Name.Name)
				if ln == "acceptownership" || ln == "acceptadmin" || ln == "proposeowner" || ln == "proposeadmin" {
					hasTwoStepOwner = true
				}
			}
		}
	}

	var allFindings []Finding
	var allEdges []CallEdge
	for _, pf := range files {
		f, e := analyzeParsedFile(pf, globalVars, hasTwoStepOwner)
		allFindings = append(allFindings, f...)
		allEdges = append(allEdges, e...)
	}

	// Sort deterministically by severity, rule ID, file, line.
	sort.Slice(allFindings, func(i, j int) bool {
		si, sj := severityRank(allFindings[i].Severity), severityRank(allFindings[j].Severity)
		if si != sj {
			return si < sj
		}
		if allFindings[i].RuleID != allFindings[j].RuleID {
			return allFindings[i].RuleID < allFindings[j].RuleID
		}
		if allFindings[i].File != allFindings[j].File {
			return allFindings[i].File < allFindings[j].File
		}
		return allFindings[i].Line < allFindings[j].Line
	})

	sort.Slice(allEdges, func(i, j int) bool {
		if allEdges[i].File != allEdges[j].File {
			return allEdges[i].File < allEdges[j].File
		}
		if allEdges[i].Line != allEdges[j].Line {
			return allEdges[i].Line < allEdges[j].Line
		}
		return allEdges[i].From+allEdges[i].To < allEdges[j].From+allEdges[j].To
	})

	summary := Summary{}
	for _, f := range allFindings {
		switch f.Severity {
		case SeverityCritical:
			summary.Critical++
		case SeverityHigh:
			summary.High++
		case SeverityMedium:
			summary.Medium++
		case SeverityLow:
			summary.Low++
		}
	}
	summary.Total = len(allFindings)

	score := 100 - summary.Critical*28 - summary.High*16 - summary.Medium*8 - summary.Low*4
	if score < 0 {
		score = 0
	}

	verdict := VerdictVerified
	if summary.Critical > 0 || score < 60 {
		verdict = VerdictBlock
	} else if summary.High > 0 || summary.Medium > 0 || score < 90 {
		verdict = VerdictWarn
	}

	rep := &Report{
		Tool:        ToolName,
		Version:     ToolVersion,
		Target:      target,
		PackagePath: pkgPath,
		Score:       score,
		Verdict:     verdict,
		Files:       digests,
		Summary:     summary,
		Findings:    allFindings,
		CallGraph:   allEdges,
	}
	rep.AttestationDigest = computeAttestationDigest(rep)
	return rep
}

func severityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 0
	case SeverityHigh:
		return 1
	case SeverityMedium:
		return 2
	default:
		return 3
	}
}

func computeAttestationDigest(r *Report) string {
	h := sha256.New()
	fmt.Fprintf(h, "crosscheck:%s|%s|%d|%s\n", r.Version, r.PackagePath, r.Score, r.Verdict)
	for _, fd := range r.Files {
		fmt.Fprintf(h, "file:%s:%s\n", fd.File, fd.SHA256)
	}
	for _, f := range r.Findings {
		fmt.Fprintf(h, "finding:%s:%s:%s:%d\n", f.RuleID, f.Severity, f.File, f.Line)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func detectGnoModulePath(dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, "gnomod.toml"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "module") && strings.Contains(line, "=") {
			parts := strings.SplitN(line, "=", 2)
			return strings.Trim(strings.TrimSpace(parts[1]), `"'`)
		}
	}
	return ""
}

// ToSARIF serializes the Report into a standards-compliant SARIF 2.1.0 document.
func (r *Report) ToSARIF() ([]byte, error) {
	rules := make([]map[string]any, 0, len(Catalog()))
	for _, meta := range Catalog() {
		rules = append(rules, map[string]any{
			"id":               meta.ID,
			"name":             meta.Title,
			"shortDescription": map[string]any{"text": meta.Title},
			"fullDescription":  map[string]any{"text": meta.Description},
			"help":             map[string]any{"text": meta.Remediation},
			"properties": map[string]any{
				"category": meta.Category,
				"severity": string(meta.Severity),
			},
		})
	}

	results := make([]map[string]any, 0, len(r.Findings))
	for _, f := range r.Findings {
		level := "note"
		switch f.Severity {
		case SeverityCritical, SeverityHigh:
			level = "error"
		case SeverityMedium:
			level = "warning"
		}
		results = append(results, map[string]any{
			"ruleId":  f.RuleID,
			"level":   level,
			"message": map[string]any{"text": f.Message},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": f.File},
						"region": map[string]any{
							"startLine": f.Line,
							"snippet":   map[string]any{"text": f.Snippet},
						},
					},
				},
			},
		})
	}

	sarif := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           r.Tool,
						"version":        r.Version,
						"informationUri": "https://github.com/alpharail-studio/crosscheck",
						"rules":          rules,
					},
				},
				"properties": map[string]any{
					"packagePath":       r.PackagePath,
					"score":             r.Score,
					"verdict":           string(r.Verdict),
					"attestationDigest": r.AttestationDigest,
				},
				"results": results,
			},
		},
	}
	return json.MarshalIndent(sarif, "", "  ")
}

// RenderBadgeSVG renders a crisp inline SVG trust badge matching the on-chain gnoweb badge.
func (r *Report) RenderBadgeSVG() string {
	bg := "#059669"
	switch r.Verdict {
	case VerdictWarn:
		bg = "#d97706"
	case VerdictBlock:
		bg = "#dc2626"
	}
	label := fmt.Sprintf("%s %d/100", r.Verdict, r.Score)
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="236" height="28" viewBox="0 0 236 28" role="img" aria-label="CrossCheck: %s">
  <rect width="98" height="28" rx="4" fill="#0f172a"/>
  <rect x="94" width="142" height="28" rx="4" fill="%s"/>
  <rect x="94" width="6" height="28" fill="%s"/>
  <text x="49" y="18" fill="#f8fafc" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="700" text-anchor="middle">CrossCheck</text>
  <text x="165" y="18" fill="#ffffff" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="700" text-anchor="middle">%s</text>
</svg>`, label, bg, bg, label)
}
