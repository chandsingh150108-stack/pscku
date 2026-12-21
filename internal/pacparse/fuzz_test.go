package pacparse

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func FuzzParseQii(f *testing.F) {
	seeds := []string{
		orphanMinimalBlock("demo"),
		"Name : demo\nVersion : 1.0-1\n",
		"Name : demo\nVersion : 1.0-1\nArchitecture : None\nProvides : None\nDepends On : None\nOptional Deps : None\nInstall Reason : Explicitly installed\nBackup Files : None\n",
		"Name : demo\nVersion : 1.0-1\nArchitecture : x86_64\nProvides : a=1\nDepends On : b>=2\nOptional Deps : c: d [installed]\nInstall Reason : 1\nBackup Files : /etc/x [unreadable]\n",
		"Name : demo\nVersion : 1.0-1\nArchitecture : x86_64\nProvides : None\nDepends On : None\nOptional Deps : None\nInstall Reason : Explicitly installed\nBackup Files : None\n\nName : demo\nVersion : 1.0-1\nArchitecture : x86_64\nProvides : None\nDepends On : None\nOptional Deps : None\nInstall Reason : Explicitly installed\nBackup Files : None\n",
		"bad\x1bcontrol\n",
		"Name : demo\r\nVersion : 1.0-1\r\n",
		"",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		recs, err := ParseQii(input)
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("ParseQii error %v does not wrap ErrMalformed", err)
			}
			return
		}
		if recs == nil {
			t.Fatalf("successful ParseQii returned nil slice")
		}
		recs2, err2 := ParseQii(input)
		if err2 != nil {
			t.Fatalf("second ParseQii failed: %v", err2)
		}
		if !reflect.DeepEqual(recs, recs2) {
			t.Fatalf("ParseQii is nondeterministic")
		}
		if len(input) <= 256*1024 {
			recsReader, err := ParseQiiReader(strings.NewReader(input))
			if err != nil {
				t.Fatalf("ParseQiiReader failed for accepted input: %v", err)
			}
			if !reflect.DeepEqual(recs, recsReader) {
				t.Fatalf("ParseQiiReader disagrees with ParseQii")
			}
		}
	})
}

func FuzzParseNameList(f *testing.F) {
	seeds := []string{
		"",
		"zlib\nbase\nbase\nfoo@bar_baz+1\nUpper-Case\n",
		"zlib\nbase",
		"base\n\nzlib\n",
		" base\n",
		"base\x1b\n",
		"-bad\n",
		".bad\n",
		"core/base\n",
		"bad\xffname\n",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		names, err := ParseNameList(input)
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("ParseNameList error %v does not wrap ErrMalformed", err)
			}
			return
		}
		if names == nil {
			t.Fatalf("successful ParseNameList returned nil slice")
		}
		for i, name := range names {
			if err := ValidatePackageName(name); err != nil {
				t.Fatalf("accepted invalid name %q: %v", name, err)
			}
			if i > 0 && names[i-1] >= name {
				t.Fatalf("names not strictly sorted unique at %d: %q >= %q", i, names[i-1], name)
			}
		}
		names2, err2 := ParseNameList(input)
		if err2 != nil {
			t.Fatalf("second ParseNameList failed: %v", err2)
		}
		if !reflect.DeepEqual(names, names2) {
			t.Fatalf("ParseNameList is nondeterministic")
		}
		if len(input) <= 256*1024 {
			namesReader, err := ParseNameListReader(strings.NewReader(input))
			if err != nil {
				t.Fatalf("ParseNameListReader failed for accepted input: %v", err)
			}
			if !reflect.DeepEqual(names, namesReader) {
				t.Fatalf("ParseNameListReader disagrees with ParseNameList")
			}
		}
	})
}
