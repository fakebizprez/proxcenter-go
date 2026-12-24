// Package pveform turns values of a JSON body into the form Proxmox VE takes,
// with the text JavaScript makes of them, because Proxmox judges that text.
package pveform

import (
	"maps"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Text is String(v) in JavaScript.
func Text(v any) string {
	switch v := v.(type) {
	case nil:
		return "null"
	case []any:
		parts := make([]string, len(v))
		for i, e := range v {
			if e != nil {
				parts[i] = Text(e)
			}
		}
		return strings.Join(parts, ",")
	case map[string]any:
		return "[object Object]"
	}
	return loose.Text(v)
}

// Field is String(o[key]), which is "undefined" for a key that is absent.
func Field(o loose.Object, key string) string {
	if !o.Has(key) {
		return "undefined"
	}
	return Text(o[key])
}

// Flag is "1" for a value JavaScript takes for true, and otherwise "0".
func Flag(v any) string {
	if loose.Truthy(v) {
		return "1"
	}
	return "0"
}

// Set replaces the field of a form, or adds it.
func Set(f *proxmox.Form, name, value string) {
	for i := range *f {
		if (*f)[i][0] == name {
			(*f)[i][1] = value
			return
		}
	}
	f.Add(name, value)
}

// Keys are the keys of o in order, so that a form comes out the same each time.
func Keys(o loose.Object) []string { return slices.Sorted(maps.Keys(o)) }
