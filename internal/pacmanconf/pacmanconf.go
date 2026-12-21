// Package pacmanconf parses the subset of pacman.conf syntax needed by pscku:
// [options] and repository sections, key/value entries, comments, and recursive
// Include directives (including globs relative to the including file).
package pacmanconf

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const maxIncludeDepth = 64

// Config is the parsed, effective pacman configuration.
type Config struct {
	Options      Options
	Repositories []Repository
}

// Options holds values from the [options] section.
type Options struct {
	Architecture      []string
	RootDir           string
	DBPath            string
	CacheDir          string
	GPGDir            string
	LogFile           string
	HookDir           string
	Color             bool
	ParallelDownloads int
	SigLevel          []string
	CheckSpace        bool
	Extra             map[string][]string
}

// Repository holds a repository section. Servers preserves entry order.
type Repository struct {
	Name     string
	Servers  []string
	SigLevel []string
	Usage    []string
	Extra    map[string][]string
}

type sectionMode int

const (
	modeNone sectionMode = iota
	modeOptions
	modeRepo
)

type parser struct {
	cfg     *Config
	mode    sectionMode
	repoIdx int
	repoMap map[string]int
	stack   []string
	depth   int
	strict  bool
}

func newParser() *parser {
	return &parser{
		cfg: &Config{
			Options: Options{Extra: make(map[string][]string)},
		},
		repoIdx: -1,
		repoMap: make(map[string]int),
	}
}

// Parse reads pacman.conf syntax from r. Relative Include directives are
// resolved against the current working directory.
func Parse(r io.Reader) (*Config, error) {
	if r == nil {
		return nil, errors.New("pacmanconf: nil reader")
	}
	p := newParser()
	if err := p.parseStream(r, "<input>", ""); err != nil {
		return nil, err
	}
	return p.cfg, nil
}

// Load parses the pacman.conf file at path, resolving relative Includes
// against the directory of the file containing them.
func Load(path string) (*Config, error) {
	return load(path, false)
}

func load(path string, strict bool) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("pacmanconf: empty path")
	}
	p := newParser()
	p.strict = strict
	if err := p.parseFile(path); err != nil {
		return nil, err
	}
	return p.cfg, nil
}

func (p *parser) parseFile(path string) error {
	if p.depth >= maxIncludeDepth {
		return p.errf("include", fmt.Sprintf("include depth exceeds maximum of %d", maxIncludeDepth),
			"include depth exceeds maximum of %d", maxIncludeDepth)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		if p.strict {
			return fmt.Errorf("resolve include path: %w", err)
		}
		return fmt.Errorf("resolve include path %q: %w", path, err)
	}
	abs = filepath.Clean(abs)
	for _, active := range p.stack {
		if active == abs {
			if p.strict {
				return p.strictSyntax("include", "include cycle detected")
			}
			return fmt.Errorf("include cycle detected at %q", abs)
		}
	}
	f, err := os.Open(abs)
	if err != nil {
		if p.strict {
			return strictIOError("open", err)
		}
		return fmt.Errorf("open %q: %w", abs, err)
	}
	defer f.Close()

	p.stack = append(p.stack, abs)
	p.depth++
	err = p.parseStream(f, abs, filepath.Dir(abs))
	p.depth--
	p.stack = p.stack[:len(p.stack)-1]
	return err
}

func (p *parser) parseStream(r io.Reader, name, baseDir string) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	lineNo := 0
	first := true
	for scanner.Scan() {
		line := scanner.Text()
		if first {
			line = strings.TrimPrefix(line, "\ufeff")
			first = false
		}
		lineNo++
		line = strings.TrimSpace(stripInlineComment(line))
		if line == "" {
			continue
		}
		if err := p.handleLine(line, baseDir); err != nil {
			if p.strict {
				return err
			}
			return fmt.Errorf("%s:%d: %w", name, lineNo, err)
		}
	}
	if err := scanner.Err(); err != nil {
		if p.strict {
			return strictIOError("read", err)
		}
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func stripInlineComment(line string) string {
	for i := 0; i < len(line); i++ {
		if line[i] != '#' {
			continue
		}
		if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
			return line[:i]
		}
	}
	return line
}

func (p *parser) handleLine(line, baseDir string) error {
	if strings.HasPrefix(line, "[") {
		if !strings.HasSuffix(line, "]") {
			return p.errf("config", "malformed section header", "malformed section header %q", line)
		}
		section := strings.TrimSpace(line[1 : len(line)-1])
		if section == "" {
			return p.errf("config", "empty section name", "empty section name")
		}
		if strings.EqualFold(section, "options") {
			p.mode = modeOptions
			p.repoIdx = -1
			return nil
		}
		if p.strict {
			if _, exists := p.repoMap[section]; exists {
				return p.strictSyntax("repositories", "duplicate repository section")
			}
		}
		p.enterRepository(section)
		return nil
	}

	key, value, hasValue := splitEntry(line)
	if key == "" {
		return p.errf("config", "missing key", "missing key in %q", line)
	}
	value = strings.TrimSpace(value)

	if strings.EqualFold(key, "Include") {
		if !hasValue || value == "" {
			return p.errf("config", "Include requires a path", "Include requires a path")
		}
		return p.handleInclude(value, baseDir)
	}

	switch p.mode {
	case modeOptions:
		return p.applyOption(key, value, hasValue)
	case modeRepo:
		return p.applyRepository(p.repoIdx, key, value, hasValue)
	default:
		return p.errf("config", "entry appears before any section", "entry %q appears before any section", key)
	}
}

func splitEntry(line string) (key, value string, hasValue bool) {
	idx := strings.IndexByte(line, '=')
	if idx < 0 {
		return strings.TrimSpace(line), "", false
	}
	return strings.TrimSpace(line[:idx]), line[idx+1:], true
}

func (p *parser) enterRepository(name string) {
	if idx, ok := p.repoMap[name]; ok {
		p.mode = modeRepo
		p.repoIdx = idx
		return
	}
	p.cfg.Repositories = append(p.cfg.Repositories, Repository{
		Name:  name,
		Extra: make(map[string][]string),
	})
	idx := len(p.cfg.Repositories) - 1
	p.repoMap[name] = idx
	p.mode = modeRepo
	p.repoIdx = idx
}

func (p *parser) handleInclude(value, baseDir string) error {
	pattern := value
	if !filepath.IsAbs(pattern) {
		if baseDir == "" {
			baseDir = "."
		}
		pattern = filepath.Join(baseDir, pattern)
	}

	if strings.ContainsAny(pattern, "*?[") {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return p.errf("config", "invalid Include glob", "invalid Include glob %q: %w", value, err)
		}
		if len(matches) == 0 {
			if p.strict {
				return p.strictSyntax("config", "Include glob matched no files")
			}
			return nil
		}
		for _, match := range matches {
			if err := p.parseFile(match); err != nil {
				return err
			}
		}
		return nil
	}
	return p.parseFile(pattern)
}

func (p *parser) applyOption(key, value string, hasValue bool) error {
	o := &p.cfg.Options
	switch strings.ToLower(key) {
	case "architecture":
		if !hasValue {
			return p.errf("architecture", "Architecture requires a value", "Architecture requires a value")
		}
		o.Architecture = append(o.Architecture, strings.Fields(value)...)
	case "rootdir":
		if err := p.requireValue("config", "RootDir", hasValue); err != nil {
			return err
		}
		o.RootDir = value
	case "dbpath":
		if err := p.requireValue("db_path", "DBPath", hasValue); err != nil {
			return err
		}
		o.DBPath = value
	case "cachedir":
		if err := p.requireValue("config", "CacheDir", hasValue); err != nil {
			return err
		}
		o.CacheDir = value
	case "gpgdir":
		if err := p.requireValue("config", "GPGDir", hasValue); err != nil {
			return err
		}
		o.GPGDir = value
	case "logfile":
		if err := p.requireValue("config", "LogFile", hasValue); err != nil {
			return err
		}
		o.LogFile = value
	case "hookdir":
		if err := p.requireValue("config", "HookDir", hasValue); err != nil {
			return err
		}
		o.HookDir = value
	case "color":
		v, err := p.parseBoolOption("Color", value, hasValue)
		if err != nil {
			return err
		}
		o.Color = v
	case "paralleldownloads":
		if err := p.requireValue("config", "ParallelDownloads", hasValue); err != nil {
			return err
		}
		n, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil || n < 0 {
			return p.errf("config", "invalid ParallelDownloads value", "invalid ParallelDownloads value %q", value)
		}
		o.ParallelDownloads = n
	case "siglevel":
		if !hasValue {
			return p.errf("config", "SigLevel requires a value", "SigLevel requires a value")
		}
		o.SigLevel = append(o.SigLevel, strings.Fields(value)...)
	case "checkspace":
		v, err := p.parseBoolOption("CheckSpace", value, hasValue)
		if err != nil {
			return err
		}
		o.CheckSpace = v
	default:
		o.Extra[key] = append(o.Extra[key], extraValue(value, hasValue))
	}
	return nil
}

func (p *parser) applyRepository(idx int, key, value string, hasValue bool) error {
	r := &p.cfg.Repositories[idx]
	switch strings.ToLower(key) {
	case "server":
		if !hasValue || value == "" {
			return p.errf("repositories", "Server requires a value", "Server requires a value")
		}
		r.Servers = append(r.Servers, value)
	case "siglevel":
		if !hasValue {
			return p.errf("repositories", "SigLevel requires a value", "SigLevel requires a value")
		}
		r.SigLevel = append(r.SigLevel, strings.Fields(value)...)
	case "usage":
		if !hasValue {
			return p.errf("repositories", "Usage requires a value", "Usage requires a value")
		}
		r.Usage = append(r.Usage, strings.Fields(value)...)
	default:
		r.Extra[key] = append(r.Extra[key], extraValue(value, hasValue))
	}
	return nil
}

func (p *parser) requireValue(field, key string, hasValue bool) error {
	if !hasValue {
		return p.errf(field, key+" requires a value", "%s requires a value", key)
	}
	return nil
}

func (p *parser) parseBoolOption(key, value string, hasValue bool) (bool, error) {
	if !hasValue {
		return true, nil
	}
	if strings.TrimSpace(value) == "" {
		return false, p.errf("config", "invalid "+key+" value", "invalid %s value %q", key, value)
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "yes", "on", "1":
		return true, nil
	case "false", "no", "off", "0":
		return false, nil
	default:
		return false, p.errf("config", "invalid "+key+" value", "invalid %s value %q", key, value)
	}
}

func extraValue(value string, hasValue bool) string {
	if !hasValue {
		return "true"
	}
	return value
}
