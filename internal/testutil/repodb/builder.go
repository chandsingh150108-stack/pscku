// Package repodb builds in-memory pacman sync database fixtures for tests.
package repodb

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Package describes a single package entry in a sync database.
type Package struct {
	Name        string
	Version     string
	Description string
	Arch        string
	Filename    string
	Depends     []string
	Provides    []string
	Conflicts   []string
	Replaces    []string
	Size        int64
	SHA256      string
	MD5         string
}

// DescFor renders the pacman desc file for p.
func DescFor(p Package) []byte {
	var b bytes.Buffer
	writeField := func(key, value string) {
		b.WriteString("%")
		b.WriteString(key)
		b.WriteString("%\n")
		if value != "" {
			b.WriteString(value)
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}
	writeField("NAME", p.Name)
	writeField("VERSION", p.Version)
	writeField("DESC", p.Description)
	writeField("ARCH", p.Arch)
	writeField("FILENAME", p.Filename)
	writeField("CSIZE", strconv.FormatInt(p.Size, 10))
	writeField("SHA256SUM", p.SHA256)
	writeField("MD5SUM", p.MD5)
	writeField("DEPENDS", strings.Join(p.Depends, " "))
	writeField("PROVIDES", strings.Join(p.Provides, " "))
	writeField("CONFLICTS", strings.Join(p.Conflicts, " "))
	writeField("REPLACES", strings.Join(p.Replaces, " "))
	return b.Bytes()
}

func validateToken(field, value string) error {
	if value == "" {
		return fmt.Errorf("repodb: %s is required", field)
	}
	if strings.ContainsAny(value, "/\\\x00\n\r") {
		return fmt.Errorf("repodb: %s %q contains forbidden path or control characters", field, value)
	}
	if value == "." || value == ".." || strings.HasPrefix(value, "..") {
		return fmt.Errorf("repodb: %s %q is path-dangerous", field, value)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("repodb: %s contains control character", field)
		}
	}
	return nil
}

func validateFreeText(field, value string) error {
	if strings.ContainsAny(value, "\x00\n\r") {
		return fmt.Errorf("repodb: %s contains newline or NUL", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("repodb: %s contains control character", field)
		}
	}
	return nil
}

func validateList(field string, values []string) error {
	for _, v := range values {
		if v == "" {
			return fmt.Errorf("repodb: %s contains empty entry", field)
		}
		if err := validateFreeText(field, v); err != nil {
			return err
		}
	}
	return nil
}

func validatePackage(p Package) error {
	for _, req := range []struct{ name, value string }{
		{"Name", p.Name},
		{"Version", p.Version},
		{"Arch", p.Arch},
		{"Filename", p.Filename},
	} {
		if err := validateToken(req.name, req.value); err != nil {
			return err
		}
	}
	if err := validateFreeText("Description", p.Description); err != nil {
		return err
	}
	if p.Size < 0 {
		return fmt.Errorf("repodb: Size must not be negative")
	}
	for _, l := range []struct {
		name   string
		values []string
	}{
		{"Depends", p.Depends},
		{"Provides", p.Provides},
		{"Conflicts", p.Conflicts},
		{"Replaces", p.Replaces},
	} {
		if err := validateList(l.name, l.values); err != nil {
			return err
		}
	}
	if err := validateFreeText("SHA256", p.SHA256); err != nil {
		return err
	}
	if err := validateFreeText("MD5", p.MD5); err != nil {
		return err
	}
	entry := p.Name + "-" + p.Version + "/desc"
	if len(entry) > 100 {
		return fmt.Errorf("repodb: tar entry name %q exceeds 100 bytes", entry)
	}
	return nil
}

// BuildSyncDB writes a deterministic gzipped tar of pacman desc entries.
func BuildSyncDB(w io.Writer, pkgs []Package) error {
	if w == nil {
		return errors.New("repodb: nil writer")
	}
	entries := make(map[string]Package, len(pkgs))
	for _, p := range pkgs {
		if err := validatePackage(p); err != nil {
			return err
		}
		name := p.Name + "-" + p.Version + "/desc"
		if _, ok := entries[name]; ok {
			return fmt.Errorf("repodb: duplicate entry %q", name)
		}
		entries[name] = p
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)

	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for _, name := range names {
		body := DescFor(entries[name])
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     name,
			Mode:     0o644,
			Uid:      0,
			Gid:      0,
			Size:     int64(len(body)),
			ModTime:  time.Unix(0, 0).UTC(),
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return fmt.Errorf("repodb: write header %q: %w", name, err)
		}
		if _, err := tw.Write(body); err != nil {
			return fmt.Errorf("repodb: write body %q: %w", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("repodb: close tar: %w", err)
	}

	gw, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return err
	}
	gw.Header.OS = 255
	if _, err := gw.Write(tarBuf.Bytes()); err != nil {
		_ = gw.Close()
		return fmt.Errorf("repodb: write gzip: %w", err)
	}
	if err := gw.Close(); err != nil {
		return fmt.Errorf("repodb: close gzip: %w", err)
	}
	return nil
}
