package main

import (
	"strings"
	"testing"
)

// TestNotices looks for the licenses of what is inside the program without
// being a module: files of others lie beside their license, also in a folder
// that only a package above them embeds.
func TestNotices(t *testing.T) {
	var b strings.Builder
	if err := write(&b, []string{"github.com/fakebizprez/proxcenter-go/backend/portal"}); err != nil {
		t.Fatal(err)
	}
	for what, text := range map[string]string{
		"the typeface":        "The Atkinson Hyperlegible Next Project Authors",
		"the one for code":    "The Atkinson Hyperlegible Mono Project Authors",
		"the license of them": "SIL OPEN FONT LICENSE Version 1.1",
		"templ":               "github.com/a-h/templ v",
		"noVNC":               "noVNC is Copyright (C) 2022 The noVNC authors",
		"the license of it":   "Mozilla Public License Version 2.0",
		"of parts of it":      "Redistribution and use in source and binary forms",
		"pako":                "Vitaly Puzrin and Andrei Tuputcyn",
		"Go":                  "Go, LICENSE",
	} {
		if !strings.Contains(b.String(), text) {
			t.Errorf("%s: %q is missing", what, text)
		}
	}
}
