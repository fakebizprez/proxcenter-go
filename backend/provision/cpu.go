package provision

import (
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/quota"
)

// usualCPU is what Proxmox gives a machine that names no processor.
const usualCPU = "kvm64"

var (
	modelForm = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	cpuOption = regexp.MustCompile(`(?i)^[a-z][a-z0-9_-]*$`)
)

// CPUs is what a virtual datacenter allows for processors.
type CPUs struct {
	limited  bool     // only the models below
	models   []string // in order
	standard string
	advanced bool // flags, NUMA and limits may be set
}

// CPUsOf reads the policy of a virtual datacenter. It asks the node for its
// models only when the policy needs them. An answer that cannot be read allows
// no model.
func CPUsOf(c *api.Call, conn proxmox.Connection, node string, p quota.CPU) CPUs {
	out := CPUs{standard: strings.TrimSpace(p.Default), advanced: p.Advanced}
	switch p.Mode {
	case "selected":
		out.limited = true
		for _, m := range p.Models {
			if m = strings.TrimSpace(m); modelForm.MatchString(m) {
				out.models = append(out.models, m)
			}
		}
	case "custom":
		out.limited = true
		type model struct{ Name, Custom any }
		all, err := proxmox.Get[[]model](c.Context(), c.Proxmox, conn, "/nodes/"+proxmox.Escape(node)+"/capabilities/qemu/cpu")
		if err != nil {
			c.Log.Warn("cannot list the processor models of a node", "connection", conn.ID, "node", node, "error", err)
		}
		for _, m := range all {
			name, _ := m.Name.(string)
			name = strings.TrimSpace(name)
			own := strings.HasPrefix(name, "custom-")
			if name == "" || !own && m.Custom != true && m.Custom != 1.0 {
				continue
			}
			if !own {
				name = "custom-" + name
			}
			out.models = append(out.models, name)
		}
	}
	slices.SortFunc(out.models, loose.Compare)
	out.models = slices.Compact(out.models)
	return out
}

// Allows reports whether a machine may have a model.
func (p CPUs) Allows(model string) bool { return !p.limited || slices.Contains(p.models, model) }

// Standard returns the model for a machine that names none, "" when Proxmox may
// choose.
func (p CPUs) Standard() (string, error) {
	switch {
	case !p.limited:
		return "", nil
	case slices.Contains(p.models, p.standard):
		return p.standard, nil
	case len(p.models) > 0:
		return p.models[0], nil
	}
	return "", api.Refuse(http.StatusBadRequest, "The vDC compute policy allows no CPU model on this cluster.")
}

// CPUModel reads the model of a processor such as "host,flags=+aes". plain is
// false when there is more to it than the model.
func CPUModel(cpu string) (model string, plain bool) {
	plain = true
	for part := range strings.SplitSeq(cpu, ",") {
		part = strings.TrimSpace(part)
		key, value, ok := strings.Cut(part, "=")
		switch {
		case part == "":
		case !ok:
			if model == "" {
				model = part
			}
		case key == "cputype":
			model = value
		case key == "flags":
			if strings.Trim(value, "; ") != "" {
				plain = false
			}
		case cpuOption.MatchString(key):
			plain = false
		}
	}
	return model, plain
}

// Check refuses a processor that the policy does not allow. now is the model of
// the guest, which it may always keep.
func (p CPUs) Check(body loose.Object, now string) error {
	no := func(message string) error { return api.Refuse(http.StatusBadRequest, message) }
	names := strings.Join(p.models, ", ")
	if names == "" {
		names = "none"
	}
	gone := slices.Concat(listed(body["delete"]), listed(body["revert"]))
	if cpu := text(body["cpu"]); cpu != "" {
		model, plain := CPUModel(cpu)
		if model != "" && model != now && !p.Allows(model) {
			return no(`CPU model "` + model + `" is not allowed by the vDC compute policy. Allowed models: ` + names + ".")
		}
		if !p.advanced && !plain {
			return no("CPU flags and advanced CPU options are disabled by the vDC compute policy.")
		}
	}
	if slices.Contains(gone, "cpu") && now != usualCPU && !p.Allows(usualCPU) {
		return no(`Resetting the CPU model to "` + usualCPU + `" is not allowed by the vDC compute policy. Allowed models: ` + names + ".")
	}
	if p.advanced {
		return nil
	}
	for _, key := range []string{"numa", "cpulimit", "cpuunits"} {
		if text(body[key]) != "" || slices.Contains(gone, key) {
			return no(`"` + key + `" is locked by the vDC compute policy (advanced CPU settings are disabled).`)
		}
	}
	return nil
}
