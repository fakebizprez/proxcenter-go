package harness

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func init() {
	scenarios["firewall-publish"] = fwPublish()
	scenarios["firewall-publish-refused"] = fwPublishRefused()
}

// fwRuleBook keeps a list of rules as Proxmox does: a new rule goes on top, a
// rule moves before another one, and each change gives the list a new digest.
func fwRuleBook(path string, rules ...obj) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		var rows []obj
		for _, r := range rules {
			rows = append(rows, maps.Clone(r))
		}
		version := 1
		answer := func(call string, f func(form url.Values)) {
			s.PVE.Answer(call, PVEReply(func(form url.Values) any {
				if d := form.Get("digest"); d != "" && d != fmt.Sprintf("v%d", version) {
					return PVERefusal{500, "detected modified configuration - file changed by other user? Try again."}
				}
				f(form)
				version++
				return nil
			}))
		}
		write := func(r obj, form url.Values) {
			for k := range form {
				switch v := form.Get(k); k {
				case "digest", "moveto":
				case "delete":
					for _, gone := range strings.Split(v, ",") {
						delete(r, gone)
					}
				case "enable":
					r[k], _ = strconv.Atoi(v)
				default:
					r[k] = v
				}
			}
		}
		s.PVE.Answer("GET "+path, PVEReply(func(url.Values) any {
			out := list{}
			for i, r := range rows {
				r = maps.Clone(r)
				r["pos"], r["digest"] = i, fmt.Sprintf("v%d", version)
				out = append(out, r)
			}
			return out
		}))
		answer("POST "+path, func(form url.Values) {
			r := obj{}
			write(r, form)
			rows = slices.Insert(rows, 0, r)
		})
		for i := range 8 {
			at := path + "/" + strconv.Itoa(i)
			answer("PUT "+at, func(form url.Values) {
				if form.Get("moveto") == "" {
					write(rows[i], form)
					return
				}
				to, _ := strconv.Atoi(form.Get("moveto"))
				r := rows[i]
				if rows = slices.Delete(rows, i, i+1); to > i {
					to--
				}
				rows = slices.Insert(rows, to, r)
			})
			answer("DELETE "+at, func(url.Values) { rows = slices.Delete(rows, i, i+1) })
		}
	}
}

const fwEngine = "[pc-microseg]"

var (
	fwCluster   = obj{"kind": "cluster"}
	fwHost      = obj{"kind": "host", "node": "pve1"}
	fwScope     = obj{"kind": "guest", "node": "pve1", "vmType": "qemu", "vmid": 100}
	fwZone      = obj{"kind": "guest", "node": "pve2", "vmType": "lxc", "vmid": 200}
	fwPublished = fwPath + "/publish/{{conn}}"
	fwFirst     = obj{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "22", "comment": "ssh"}
	fwSecond    = obj{"type": "in", "action": "DROP", "enable": 1, "source": "10.0.0.0/8", "icmp-type": "any", "proto": "icmp"}
	fwThird     = obj{"type": "group", "action": "web", "enable": 0}
)

var fwBooks = ndDo(fwAnswers,
	fwRuleBook("/cluster/firewall/rules", fwFirst, fwSecond, fwThird),
	fwRuleBook("/nodes/pve1/firewall/rules"),
	fwRuleBook("/nodes/pve1/qemu/100/firewall/rules", fwFirst, fwSecond),
	fwRuleBook("/nodes/pve2/lxc/200/firewall/rules",
		obj{"type": "group", "action": "pcz-1", "enable": 1, "comment": fwEngine + " zone"},
		fwFirst, fwSecond,
		obj{"type": "in", "action": "ACCEPT", "enable": 1, "comment": fwEngine + " observe"}),
	csAnswers(map[string]any{
		"GET /nodes/pve2/lxc/200/config":  obj{"net0": "name=eth0,bridge=vmbr0", "digest": "c2"},
		"PUT /nodes/pve2/lxc/200/config":  nil,
		"GET /nodes/pve1/qemu/100/config": obj{"digest": "c1", "net0": "virtio=BC:24:11:00:00:01,firewall=0,bridge=vmbr0", "net1": "virtio=BC:24:11:00:00:02,firewall=1", "net2": "virtio=BC:24:11:00:00:03,bridge=vmbr0"},
	}))

func fwOps(ops ...any) obj { return obj{"ops": ops} }

func fwOp(kind string, scope obj, more obj) obj {
	op := obj{"kind": kind, "scope": scope}
	maps.Copy(op, more)
	return op
}

func fwPublish() []Step {
	publish := func(name string, status int, body obj) Step {
		return tnSend(name, "admin", "POST", fwPublished, body, status)
	}
	return append(tnStage(),
		publish("put a rule on top", 200, fwOps(fwOp("rule.add", fwCluster, obj{"index": 0, "ref": "a", "rule": obj{"type": "out", "action": "REJECT", "dest": " 10.0.0.1 ", "log": "nolog"}}))).tnBefore(fwBooks),
		publish("put rules further down", 200, fwOps(
			fwOp("rule.add", fwCluster, obj{"index": 2, "rule": obj{"type": "in", "action": "ACCEPT", "enable": 0, "source": "+dc/admins", "proto": "tcp", "dport": "443", "sport": "1", "macro": "HTTPS", "iface": "net0", "log": "info", "comment": "  web ", "icmp-type": "any"}}),
			fwOp("rule.add", fwHost, obj{"index": 0, "rule": obj{"type": "group", "action": "web"}}))),
		publish("edit, move and delete", 200, obj{"digests": obj{"guest:qemu/100": "v1"}, "ops": list{
			fwOp("rule.edit", fwScope, obj{"pos": 0, "expect": fwFirst, "patch": obj{"enable": 0, "source": "10.1.1.1", "comment": "", "log": "nolog"}}),
			fwOp("rule.move", fwScope, obj{"pos": 0, "to": 1}),
			fwOp("rule.move", fwScope, obj{"pos": 1, "to": 0, "expect": obj{"type": "in", "action": "ACCEPT", "source": "10.1.1.1", "proto": "tcp", "dport": "22"}}),
			fwOp("rule.edit", fwScope, obj{"pos": 1, "patch": obj{"type": "out", "action": "ACCEPT"}}),
			fwOp("rule.delete", fwScope, obj{"pos": 0})}}),
		publish("set options", 200, obj{"digests": obj{"cluster#options": "o1"}, "ops": list{
			fwOp("options.set", fwCluster, obj{"options": obj{"policy_out": "DROP", "enable": 0, "log_level_out": "info"}}),
			fwOp("options.set", fwHost, obj{"options": obj{"log_level_in": "nolog"}}),
			fwOp("options.set", fwScope, obj{"options": obj{"enable": 1, "policy_in": "REJECT"}}),
			fwOp("options.set", fwZone, obj{"options": obj{"policy_out": "ACCEPT"}})}}),
		publish("turn guests on", 200, fwOps(fwOp("guest.enable", fwScope, nil), fwOp("guest.enable", fwZone, nil))),
		publish("a guest whose cards are on", 200, fwOps(fwOp("guest.enable", fwScope, nil))).tnBefore(csAnswers(map[string]any{"GET /nodes/pve1/qemu/100/config": obj{"net0": "virtio=x,firewall=1"}, "GET /nodes/pve1/qemu/100/firewall/options": obj{"enable": "1"}})),

		publish("rules changed meanwhile", 409, obj{"digests": obj{"cluster": "old"}, "ops": list{fwOp("options.set", fwHost, obj{"options": obj{"enable": 1}}), fwOp("rule.delete", fwCluster, obj{"pos": 0})}}).tnBefore(fwBooks),
		publish("options changed meanwhile", 409, obj{"digests": obj{"cluster#options": "old"}, "ops": list{fwOp("options.set", fwCluster, obj{"options": obj{"enable": 1}})}}),
		publish("no rule there", 409, fwOps(fwOp("rule.delete", fwCluster, obj{"pos": 0}), fwOp("rule.delete", fwCluster, obj{"pos": 9}))),
		publish("another rule there", 409, fwOps(fwOp("rule.edit", fwCluster, obj{"pos": 0, "expect": obj{"type": "in"}, "patch": obj{"enable": 0}}))),
		publish("a rule of the engine", 409, fwOps(fwOp("rule.delete", fwZone, obj{"pos": 0}))),
		publish("across a rule of the engine", 409, fwOps(fwOp("rule.move", fwZone, obj{"pos": 1, "to": 3}))),
		publish("above the rules of the engine", 409, fwOps(fwOp("rule.add", fwZone, obj{"index": 0, "rule": fwFirst}))),
		publish("below the rules of the engine", 409, fwOps(fwOp("rule.add", fwZone, obj{"index": 4, "rule": fwFirst}))),
		publish("among the rules of a zone", 200, fwOps(fwOp("rule.add", fwZone, obj{"index": 3, "rule": fwFirst}))),
		publish("options of the engine", 409, fwOps(fwOp("options.set", fwZone, obj{"options": obj{"enable": 0}}))),
		publish("Proxmox refuses a rule", 502, fwOps(fwOp("rule.delete", fwHost, obj{"pos": 0}), fwOp("rule.add", fwHost, obj{"index": 0, "rule": fwFirst}))).tnBefore(ndDo(fwRuleBook("/nodes/pve1/firewall/rules", fwFirst), csAnswers(map[string]any{"POST /nodes/pve1/firewall/rules": PVERefusal{400, "Parameter verification failed."}}))),
		publish("Proxmox saw another change", 409, fwOps(fwOp("options.set", fwCluster, obj{"options": obj{"enable": 1}}))).tnBefore(csAnswers(map[string]any{"PUT /cluster/firewall/options": PVERefusal{500, "detected modified configuration - file changed by other user? Try again."}})),
		publish("a new rule is not on top", 409, fwOps(fwOp("rule.add", fwCluster, obj{"index": 1, "rule": fwFirst}))).tnBefore(csAnswers(map[string]any{"POST /cluster/firewall/rules": nil, "GET /cluster/firewall/rules": list{fwSecond}})),
		publish("Proxmox is down", 502, fwOps(fwOp("rule.delete", fwCluster, obj{"pos": 0}))).tnBefore(breakPVE(Down)).tnBut(onlyReads, tnRepeated),
		tnSend("an unknown connection", "admin", "POST", fwPath+"/publish/nope", fwOps(fwOp("guest.enable", fwScope, nil)), 404),
		Step{Name: "database lost", As: "admin", Method: "POST", Path: fwPublished, JSON: fwOps(fwOp("guest.enable", fwScope, nil)), NoDatabase: true}.tnBefore(breakPVE(Healthy)).tnBut("status", fwNoDatabase, "body.error", tnHidden),
	)
}

func fwPublishRefused() []Step {
	rule := func(more obj) obj {
		r := obj{"type": "in", "action": "DROP"}
		maps.Copy(r, more)
		return fwOp("rule.add", fwCluster, obj{"index": 0, "rule": r})
	}
	edit := func(more obj) obj { return fwOp("rule.edit", fwCluster, more) }
	options := func(o any) obj { return fwOp("options.set", fwCluster, obj{"options": o}) }
	steps := tnStage()
	for _, c := range []struct {
		name string
		op   any
	}{
		{"not an object", 5}, {"no scope", obj{"kind": "rule.add"}}, {"a list as scope", obj{"kind": "rule.add", "scope": list{}}},
		{"an odd node", fwOp("rule.add", obj{"kind": "host", "node": "../x"}, nil)}, {"an odd kind of scope", fwOp("rule.add", obj{"kind": "net", "node": "pve1"}, nil)},
		{"an odd type of guest", fwOp("rule.add", obj{"kind": "guest", "node": "pve1", "vmType": "kvm", "vmid": 100}, nil)},
		{"a low guest number", fwOp("rule.add", obj{"kind": "guest", "node": "pve1", "vmType": "qemu", "vmid": 99}, nil)},
		{"a guest number as text", fwOp("rule.add", obj{"kind": "guest", "node": "pve1", "vmType": "qemu", "vmid": "100"}, nil)},
		{"an odd operation", fwOp("rule.copy", fwCluster, nil)}, {"no index", fwOp("rule.add", fwCluster, nil)}, {"an index too high", fwOp("rule.add", fwCluster, obj{"index": 10001})},
		{"no rule", fwOp("rule.add", fwCluster, obj{"index": 0})}, {"an odd rule type", rule(obj{"type": "forward"})}, {"no action", rule(obj{"action": nil})}, {"an odd action", rule(obj{"action": "accept"})},
		{"a zone group", rule(obj{"type": "group", "action": "PCZ-1"})}, {"an odd group", rule(obj{"type": "group", "action": "w"})},
		{"enable as text", rule(obj{"enable": "1"})}, {"a source as number", rule(obj{"source": 1})}, {"a comment of two lines", rule(obj{"comment": "a\nb"})}, {"a long comment", rule(obj{"comment": strings.Repeat("é", 513)})},
		{"an odd log level", rule(obj{"log": "loud"})}, {"the mark of the engine", rule(obj{"comment": " [pc-microseg] x"})},
		{"no position", edit(nil)}, {"a negative position", edit(obj{"pos": -1})}, {"nothing to edit", edit(obj{"pos": 0, "patch": obj{}})}, {"a type alone", edit(obj{"pos": 0, "patch": obj{"type": "in"}})},
		{"no patch", edit(obj{"pos": 0})}, {"an odd expectation", edit(obj{"pos": 0, "expect": 1})}, {"an odd expected field", edit(obj{"pos": 0, "expect": obj{"proto": 6}})},
		{"a move to the same place", fwOp("rule.move", fwCluster, obj{"pos": 1, "to": 1})}, {"options as text", options("x")}, {"no options", options(obj{"digest": "x"})},
		{"options enable 2", options(obj{"enable": 2})}, {"an odd policy", options(obj{"policy_in": "x"})}, {"an odd log level in options", options(obj{"log_level_out": 6})},
		{"a cluster to turn on", fwOp("guest.enable", fwCluster, nil)},
	} {
		steps = append(steps, tnSend(c.name, "admin", "POST", fwPublished, fwOps(c.op), 400))
	}
	one := fwOp("rule.delete", fwCluster, obj{"pos": 0})
	return append(steps,
		tnSend("no list of operations", "admin", "POST", fwPublished, obj{}, 400),
		tnRaw("broken JSON", "admin", "POST", fwPublished, `{"ops":`, 400),
		tnRaw("null", "admin", "POST", fwPublished, `null`, 400),
		tnSend("no operations", "admin", "POST", fwPublished, obj{"ops": list{}}, 400),
		tnSend("operations as an object", "admin", "POST", fwPublished, obj{"ops": obj{}}, 400),
		tnSend("too many operations", "admin", "POST", fwPublished, obj{"ops": slices.Repeat(list{one}, 201)}, 400),
		tnSend("too many writes", "admin", "POST", fwPublished, obj{"ops": slices.Repeat(list{fwOp("guest.enable", fwScope, nil)}, 101)}, 400),
		tnSend("the second one is wrong", "admin", "POST", fwPublished, fwOps(one, 5), 400),
		tnSend("digests as a list", "admin", "POST", fwPublished, obj{"ops": list{one}, "digests": list{}}, 400),
		tnSend("a digest as a number", "admin", "POST", fwPublished, obj{"ops": list{one}, "digests": obj{"cluster": 1}}, 400),
		tnSend("many operations", "admin", "POST", fwPublished, obj{"ops": slices.Repeat(list{one}, 51)}, 400),
		tnSend("many operations, confirmed as text", "admin", "POST", fwPublished, obj{"ops": slices.Repeat(list{one}, 51), "confirmed": "true"}, 400),
		tnRaw("a body that is too large", "admin", "POST", fwPublished, `{"ops":[],"x":"`+strings.Repeat("x", 256<<10)+`"}`, 400),
	)
}
