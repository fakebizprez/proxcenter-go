package templates

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	s "github.com/fakebizprez/proxcenter-go/backend/settings/schema"
)

// readJSON reads a body, and refuses one that JavaScript takes for false.
func readJSON(c *api.Call) (any, error) {
	var v any
	d := json.NewDecoder(c.R.Body)
	if err := d.Decode(&v); err != nil || d.More() || v == nil || v == false || v == 0.0 || v == "" {
		return nil, api.Refuse(http.StatusBadRequest, "Invalid JSON")
	}
	return v, nil
}

var (
	diskSize   = regexp.MustCompile(`^\d+G$`)
	customFile = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*:snippets/[A-Za-z0-9_][A-Za-z0-9._-]*$`)
	vmName     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
	macForm    = regexp.MustCompile(`^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$`)
)

func field(name string, t s.Type) s.Field { return s.Field{Name: name, Type: t} }

// needed is text that must not be empty.
func needed(message string) s.Type {
	return s.String().Refine(func(v any) bool { return v != "" }, message)
}

func trimmed(v any) any {
	if text, ok := v.(string); ok {
		return s.Trim(text)
	}
	return v
}

func matches(t s.Type, form *regexp.Regexp, message string) s.Type {
	return t.Pattern("", form.MatchString, message)
}

// address accepts what JavaScript's URL does, as far as it matters here.
func address() s.Type {
	return s.String().Refine(func(v any) bool {
		u, err := url.Parse(s.Trim(v.(string)))
		return err == nil && u.Scheme != "" && (u.Host != "" || u.Opaque != "" || u.Path != "" && u.Scheme != "http" && u.Scheme != "https")
	}, "Invalid URL")
}

func validCustomFile(v string) bool {
	return len(v) <= 255 && customFile.MatchString(v) && !strings.Contains(v, "..")
}

func hardwareForm() s.Type {
	return s.Object(
		field("cores", s.Int(1, 128).Default(2.0)),
		field("sockets", s.Int(1, 4).Default(1.0)),
		field("memory", s.Int(128, 1048576).Default(2048.0)),
		field("diskSize", matches(s.String(), diskSize, `diskSize must be like "20G"`).Default("20G")),
		field("scsihw", s.String().Default("virtio-scsi-single")),
		field("networkModel", s.String().Default("virtio")),
		field("networkBridge", s.String().Default("vmbr0")),
		field("vlanTag", s.Int(1, 4094).Nullable().Optional()),
		field("ostype", s.String().Default("l26")),
		field("agent", s.Bool().Default(true)),
		field("cpu", s.String().Default("host")),
		field("bios", s.Enum("seabios", "ovmf").Optional()),
		field("machine", s.Enum("i440fx", "q35").Optional()),
		field("tpm", s.Bool().Optional()),
		field("diskBus", s.Enum("scsi", "sata", "virtio", "ide").Optional()),
		field("vga", s.Enum("std", "serial0", "qxl", "virtio", "vmware").Optional()),
	)
}

func cloudInitForm(more ...s.Field) s.Type {
	return s.Object(append(more,
		field("ciuser", s.String().Optional()),
		field("sshKeys", s.String().Optional()),
		field("ipconfig0", s.String().Default("ip=dhcp")),
		field("nameserver", s.String().Optional()),
		field("searchdomain", s.String().Optional()),
		field("customFile", s.String().Trim().Max(255).Refine(func(v any) bool { return v == "" || validCustomFile(v.(string)) }, `customFile must be like "local:snippets/base.yaml"`).
			Optional().Transform(func(v any) any {
			if v == "" {
				return nil
			}
			return v
		})),
		field("customFileSlot", s.Enum("vendor", "user").Optional()),
	)...).Nullable().Optional()
}

func tenantsForm() s.Type { return s.List(s.String().Min(1).Max(64)).Max(500).Optional() }

var blueprintForm = s.Object(
	field("name", needed("name is required").Max(100).Transform(trimmed)),
	field("description", s.String().Max(500).Nullable().Optional()),
	field("imageSlug", needed("imageSlug is required")),
	field("hardware", hardwareForm()),
	field("cloudInit", cloudInitForm()),
	field("tags", s.String().Max(200).Nullable().Optional()),
	field("isPublic", s.Bool().Default(true)),
	field("isShared", s.Bool().Optional()),
	field("grantTenantIds", tenantsForm()),
)

var formats = []string{"qcow2", "raw", "vmdk", "img", "iso"}

// imageForm checks an image. A new one gets defaults, and a change may leave
// out anything.
func imageForm(isNew bool) s.Type {
	or := func(t s.Type, value any) s.Type {
		if isNew {
			return t.Default(value)
		}
		return t.Optional()
	}
	text := func(most int, value string) s.Type {
		return or(s.String().Max(most).Transform(trimmed), value)
	}
	name, source, size := s.String().Min(1).Max(100).Transform(trimmed).Optional(), s.Enum("url", "volume").Optional(), "Invalid string: must match pattern /^\\d+G$/"
	if isNew {
		name, source, size = needed("name is required").Max(100).Transform(trimmed), s.Enum("url", "volume"), `Must be like "20G"`
	}
	id := func() s.Type { return s.String().Min(1).Max(200) }
	return s.Object(
		field("name", name),
		field("vendor", text(50, "custom")), field("version", text(50, "")), field("arch", text(20, "amd64")),
		field("format", or(s.Enum(formats...), "qcow2")),
		field("sourceType", source),
		field("downloadUrl", address().Nullable().Optional()),
		field("checksumUrl", address().Nullable().Optional()),
		field("insecureTls", or(s.Bool(), false)),
		field("volumeId", s.String().Max(200).Nullable().Optional()),
		field("sourceConnectionId", id().Nullable().Optional()),
		field("sourceNode", id().Nullable().Optional()),
		field("extraLocations", or(s.List(s.Object(field("connectionId", id()), field("node", id()), field("volumeId", id()))).Max(32), []any{})),
		field("defaultDiskSize", or(matches(s.String(), diskSize, size), "20G")),
		field("minMemory", or(s.Int(128, 1048576), 512.0)), field("recommendedMemory", or(s.Int(128, 1048576), 2048.0)),
		field("minCores", or(s.Int(1, 128), 1.0)), field("recommendedCores", or(s.Int(1, 128), 2.0)),
		field("ostype", or(s.String().Max(20), "l26")),
		field("tags", s.String().Max(200).Nullable().Optional()),
		field("isShared", or(s.Bool(), false)),
		field("grantTenantIds", tenantsForm()),
	)
}

var (
	newImageForm = imageForm(true).Refine(func(v any) bool {
		b := v.(map[string]any)
		return b["sourceType"] != "url" || b["downloadUrl"] != nil && b["downloadUrl"] != ""
	}, `downloadUrl is required when sourceType is "url"`, "downloadUrl").Refine(func(v any) bool {
		b := v.(map[string]any)
		return b["sourceType"] != "volume" || b["volumeId"] != nil && b["volumeId"] != ""
	}, `volumeId is required when sourceType is "volume"`, "volumeId")
	changedImageForm = imageForm(false)
)
