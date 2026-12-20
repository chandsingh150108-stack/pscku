package officialsearch

import "testing"

func TestSearchHeaderAllowsPacmanGroupSuffix(t *testing.T) {
	output := "" +
		"core/bash 5.3.20-1 [installed]\n" +
		"    The GNU Bourne Again shell\n" +
		"extra/texlive-latexextra 2026.1-1 (texlive)\n" +
		"    LaTeX extra packages\n" +
		"extra/tree-sitter-bash 0.25.1-2 (tree-sitter-grammars)\n" +
		"    Bash grammar for tree-sitter\n"
	items, err := parseSearchOutput(output)
	if err != nil {
		t.Fatalf("parseSearchOutput rejected valid pacman group suffix: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("got %d items, want 3", len(items))
	}
	if items[1].repo != "extra" || items[1].name != "texlive-latexextra" || items[1].version != "2026.1-1" {
		t.Fatalf("unexpected grouped item: %+v", items[1])
	}
}
