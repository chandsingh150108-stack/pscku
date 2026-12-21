package orphan

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestOrphanPackagesPure(t *testing.T) {
	allowed := map[string]bool{
		"crypto/sha256":           true,
		"encoding/hex":            true,
		"encoding/json":           true,
		"path":                    true,
		"sort":                    true,
		"strings":                 true,
		"unicode":                 true,
		"unicode/utf8":            true,
		"pscku/internal/pacparse": true,
		"pscku/internal/version":  true,
	}
	forbiddenSubstrings := []string{
		"os", "io", "exec", "net", "syscall", "context", "time",
		"log", "internal/app", "internal/elevation", "internal/helperproto",
		"internal/plannerbridge", "internal/logging", "cgo",
	}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	checked := 0
	sawSelect := false
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if name == "select.go" {
			sawSelect = true
		}
		checked++
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("%s: malformed import %s", name, imp.Path.Value)
			}
			if !allowed[path] {
				t.Errorf("%s imports disallowed package %q", name, path)
			}
			if path == "C" || strings.HasPrefix(path, "C/") {
				t.Errorf("%s imports cgo package %q", name, path)
			}
			for _, bad := range forbiddenSubstrings {
				if strings.Contains(path, bad) && !allowed[path] {
					t.Errorf("%s imports forbidden-capability package %q", name, path)
					break
				}
			}
		}
		// Walk the AST to ensure there are no cgo or unsafe constructs.
		full, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse full %s: %v", name, err)
		}
		ast.Inspect(full, func(n ast.Node) bool {
			if imp, ok := n.(*ast.ImportSpec); ok {
				path, _ := strconv.Unquote(imp.Path.Value)
				if path == "unsafe" || path == "C" {
					t.Errorf("%s imports unsafe/cgo %q", name, path)
				}
			}
			return true
		})
	}
	if checked == 0 {
		t.Fatal("no production Go files found in internal/orphan")
	}
	if !sawSelect {
		t.Fatal("select.go not found in internal/orphan")
	}
}
