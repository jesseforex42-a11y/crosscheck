package gnoast

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ParsedFile holds a parsed .gno AST along with preserved raw source lines
// and extracted Gno Interrealm Phase-3 metadata.
type ParsedFile struct {
	Path            string
	RelPath         string
	PackageName     string
	RawSource       string
	Lines           []string
	FileSet         *token.FileSet
	AST             *ast.File
	Imports         map[string]string // alias/base -> full import path
	RealmImports    map[string]string // alias/base -> gno.land/r/... import path
	HasSanitizePkg  bool
	CrossingFuncs   map[string]bool
	PreprocessorFix int
}

var (
	// Matches prefix-style Gno cross syntax like `cross pkg.Fn(` while leaving
	// valid Go calls like `pkg.Fn(cross(cur), ...)` untouched.
	prefixCrossRe = regexp.MustCompile(`\bcross\s+([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)\s*\(`)
)

// Preprocess normalizes Gno-only syntax variants into standard Go syntax while
// preserving 1:1 line numbers so AST positions map directly back to .gno lines.
func Preprocess(src string) (string, int) {
	fixes := 0
	lines := strings.Split(src, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		if prefixCrossRe.MatchString(line) {
			lines[i] = prefixCrossRe.ReplaceAllString(line, "__gno_cross__($1)(")
			fixes++
		}
	}
	return strings.Join(lines, "\n"), fixes
}

// ParseSource parses raw .gno source text into a ParsedFile.
func ParseSource(path, relPath, src string) (*ParsedFile, error) {
	normalized, fixes := Preprocess(src)
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, normalized, parser.ParseComments)
	if err != nil {
		return nil, err
	}

	pf := &ParsedFile{
		Path:            path,
		RelPath:         relPath,
		PackageName:     file.Name.Name,
		RawSource:       src,
		Lines:           strings.Split(src, "\n"),
		FileSet:         fset,
		AST:             file,
		Imports:         make(map[string]string),
		RealmImports:    make(map[string]string),
		CrossingFuncs:   make(map[string]bool),
		PreprocessorFix: fixes,
	}

	for _, imp := range file.Imports {
		importPath := strings.Trim(imp.Path.Value, `"`)
		alias := defaultImportAlias(importPath)
		if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
			alias = imp.Name.Name
		}
		pf.Imports[alias] = importPath
		if strings.HasPrefix(importPath, "gno.land/r/") {
			pf.RealmImports[alias] = importPath
		}
		if strings.Contains(importPath, "markdown/sanitize") || strings.Contains(importPath, "html") {
			pf.HasSanitizePkg = true
		}
	}

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if IsCrossingFunc(fn) {
			pf.CrossingFuncs[fn.Name.Name] = true
		}
	}

	return pf, nil
}

// ParseFile reads and parses a .gno file from disk.
func ParseFile(path, baseDir string) (*ParsedFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	rel := path
	if baseDir != "" {
		if r, rerr := filepath.Rel(baseDir, path); rerr == nil {
			rel = filepath.ToSlash(r)
		}
	}
	return ParseSource(path, rel, string(raw))
}

// IsCrossingFunc detects Gno Interrealm Phase-2 & Phase-3 crossing functions:
//  1. First parameter has type `realm` (e.g., `func Withdraw(cur realm, amt int64)`).
//  2. Body invokes `crossing()` (Phase-2 / transitional interrealm marker).
func IsCrossingFunc(fn *ast.FuncDecl) bool {
	if fn == nil {
		return false
	}
	if fn.Type != nil && fn.Type.Params != nil && len(fn.Type.Params.List) > 0 {
		first := fn.Type.Params.List[0]
		if ident, ok := first.Type.(*ast.Ident); ok && ident.Name == "realm" {
			return true
		}
	}
	if fn.Body != nil {
		found := false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if found {
				return false
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "crossing" {
				found = true
				return false
			}
			return true
		})
		if found {
			return true
		}
	}
	return false
}

// LineOf returns the 1-indexed line number of an AST node.
func (pf *ParsedFile) LineOf(n ast.Node) int {
	if n == nil || pf.FileSet == nil {
		return 0
	}
	return pf.FileSet.Position(n.Pos()).Line
}

// Snippet returns the trimmed source line at 1-indexed line number.
func (pf *ParsedFile) Snippet(line int) string {
	if line < 1 || line > len(pf.Lines) {
		return ""
	}
	return strings.TrimSpace(pf.Lines[line-1])
}

func defaultImportAlias(importPath string) string {
	parts := strings.Split(importPath, "/")
	if len(parts) == 0 {
		return importPath
	}
	last := parts[len(parts)-1]
	// Handle Gno versioned paths like gno.land/p/nt/avl/v0 -> alias "avl"
	if len(parts) >= 2 && len(last) >= 2 && last[0] == 'v' && isDigits(last[1:]) {
		return parts[len(parts)-2]
	}
	return last
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
