package provision

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	s "github.com/fakebizprez/proxcenter-go/backend/settings/schema"
)

func field(name string, t s.Type) s.Field { return s.Field{Name: name, Type: t} }

func needed(message string) s.Type {
	return s.String().Refine(func(v any) bool { return v != "" }, message)
}

var (
	moveForm = s.Object(
		field("disk", needed("Disk name is required (e.g., scsi0)")),
		field("storage", needed("Target storage is required")),
		field("deleteSource", s.Bool().Default(true)),
		field("format", s.String().Optional()),
	)
	growForm = s.Object(
		field("disk", needed("Disk name is required (e.g., scsi0)")),
		field("size", needed("Size is required (e.g., +10G)")),
	)
	// A clone also takes any other field Proxmox knows, and its number and
	// "full" have several forms: see cloneInput.
	cloneForm = s.Object(
		field("name", s.String().Optional()), field("description", s.String().Optional()),
		field("pool", s.String().Optional()), field("snapname", s.String().Optional()),
		field("storage", s.String().Optional()), field("format", s.Enum("raw", "qcow2", "vmdk").Optional()),
		field("target", s.String().Optional()), field("ha", s.Bool().Optional()),
	)
)

// readJSON reads a body. One that is not JSON is a failure, as in Node.
func readJSON(c *api.Call) (v any, err error) {
	d := json.NewDecoder(c.R.Body)
	if err = d.Decode(&v); err == nil && d.More() {
		err = errors.New("more than one value")
	}
	if err != nil {
		return nil, api.Refuse(http.StatusInternalServerError, "The request body is not valid JSON")
	}
	return v, nil
}

func sorted[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }

// readForm reads a body and refuses one that is not JSON as other routes do.
func readForm(c *api.Call, form s.Type, into any) error {
	v, err := readJSON(c)
	if err != nil {
		return err
	}
	issues, err := form.Decode(v, into)
	if err != nil {
		return err
	}
	return wrong(issues)
}

// wrong words issues as zod's flatten does.
func wrong(issues []s.Issue) error {
	if len(issues) == 0 {
		return nil
	}
	form, fields := []string{}, map[string][]string{}
	for _, i := range issues {
		message := i["message"].(string)
		if path := i["path"].([]any); len(path) > 0 {
			name := path[0].(string)
			fields[name] = append(fields[name], message)
		} else {
			form = append(form, message)
		}
	}
	return &api.Refusal{Status: http.StatusBadRequest, Body: object{
		"error": "Invalid input", "details": object{"formErrors": form, "fieldErrors": fields},
	}}
}

func has(list []string, key string) bool { return slices.Contains(list, key) }
