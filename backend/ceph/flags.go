package ceph

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// flags are the switches that keep Ceph from reacting to an OSD that is gone,
// for the whole cluster or for one host.
func flags(r *request) error {
	if err := r.load(); err != nil {
		return err
	}
	var all, status any
	together(func() { all = r.try("/cluster/ceph/flags") }, func() { status = r.try("/cluster/ceph/status") })
	set := []any{}
	for _, f := range list(all) {
		if v := rec(f)["value"]; v == true || v == 1.0 {
			set = append(set, rec(f)["name"])
		}
	}
	scope := scopedFlags(status)
	return r.data(Row{"flags": set, "hostFlags": scope.hosts, "osdFlags": scope.osds})
}

var flagName = regexp.MustCompile(`^[A-Za-z][A-Za-z_-]*$`)

func setFlag(on bool) func(*request) error {
	return func(r *request) error {
		o, err := r.body()
		if err != nil {
			return err
		}
		flag, host := o.String("flag"), o["host"]
		if !flagName.MatchString(flag) {
			return bad("Missing or invalid 'flag' parameter")
		}
		if err := r.load(); err != nil {
			return err
		}
		if !blank(host) {
			return r.flagHost(flag, text(host), on)
		}
		value := map[bool]string{true: "1", false: "0"}[on]
		if _, err := r.send("PUT", "/cluster/ceph/flags/"+proxmox.Escape(flag), proxmox.Form{{"value", value}}); err != nil {
			return err
		}
		return r.JSON(http.StatusOK, Row{"success": true, "flag": flag, "value": on})
	}
}

// groupFlag is the command for a flag of one host. Proxmox has no call for it.
func groupFlag(flag, host string, on bool) string {
	return "ceph osd " + map[bool]string{true: "set-group", false: "unset-group"}[on] + " " + flag + " " + host
}

func byHand(command string) string { return "Run manually on a PVE node: " + command }

func (r *request) flagHost(flag, host string, on bool) error {
	if !slices.Contains([]string{"noup", "nodown", "noin", "noout"}, flag) {
		return bad("Only noup, nodown, noin and noout can be set on a host")
	}
	if _, err := nodessh.NodeName(host); err != nil {
		return bad("Invalid host name")
	}
	command := groupFlag(flag, host, on)
	result, err := r.command(r.near(r.try("/cluster/status"), host), nodessh.OpCephFlag, nodessh.AsRoot(command))
	if err != nil {
		return err
	}
	if !result.Success {
		return &api.Refusal{Status: http.StatusInternalServerError, Body: Row{"error": result.Error, "hint": byHand(command)}}
	}
	return r.JSON(http.StatusOK, Row{"success": true, "flag": flag, "host": host, "value": on})
}

// nodeFlags is what the noout routes know about a node: a node in maintenance
// should not make Ceph copy the data of its OSDs elsewhere.
type nodeFlags struct {
	HasCeph     bool     `json:"hasCeph"`
	Host        *string  `json:"crushHost"`
	OSDs        []osd    `json:"osds"`
	Noout       bool     `json:"noout"`
	HostFlags   []string `json:"hostFlags"`
	GlobalNoout bool     `json:"globalNoout"`
	Health      Row      `json:"health"`
	Others      []string `json:"otherHostsWithNoout"`
	OKToStop    *verdict `json:"okToStop,omitempty"`

	via string // the node to run commands on
	ids []int
}

func (r *request) nodeFlags() (*nodeFlags, error) {
	if err := r.load(); err != nil {
		return nil, err
	}
	out := &nodeFlags{OSDs: []osd{}, HostFlags: []string{}, Others: []string{}, via: r.near(r.try("/cluster/status"), r.node)}
	tree, err := r.get(at(out.via, "/ceph/osd"))
	if err != nil {
		return out, nil // most likely a cluster without Ceph
	}
	here := hostedBy(tree, r.node)
	status := r.try("/cluster/ceph/status")
	scope := scopedFlags(status)
	out.HasCeph, out.OSDs, out.ids, out.HostFlags = true, here.osds, here.ids(), scope.of(here.host)
	if here.host != "" {
		out.Host = &here.host
	}
	out.Noout, out.GlobalNoout = slices.Contains(out.HostFlags, "noout"), slices.Contains(here.flags, "noout")
	for _, host := range scope.names {
		if slices.Contains(scope.hosts[host], "noout") && !(here.host != "" && sameHost(host, here.host)) {
			out.Others = append(out.Others, host)
		}
	}
	if health := rec(rec(status)["health"]); health != nil {
		checks := []Row{}
		eachCheck(health, func(code string, c Row) {
			checks = append(checks, Row{"code": code, "severity": loose.Text(c["severity"]), "message": loose.Text(or(rec(c["summary"])["message"], c["message"], code))})
		})
		out.Health = Row{"status": loose.Text(or(health["status"], "UNKNOWN")), "checks": checks}
	}
	return out, nil
}

func noout(r *request) error {
	n, err := r.nodeFlags()
	if err != nil {
		return err
	}
	if r.query("precheck") == "1" && len(n.OSDs) > 0 {
		v := r.mayStop(n.via, n.ids)
		n.OKToStop = &v
	}
	return r.data(n)
}

func noOSDs() error {
	return coded(http.StatusConflict, "no_osds", "This node hosts no Ceph OSD", nil)
}

// flagged is nodeFlags for a change: there must be a host in Ceph to flag. Its
// name comes from Ceph, and goes into a command.
func (r *request) flagged(on bool) (*nodeFlags, error) {
	n, err := r.nodeFlags()
	if err != nil {
		return nil, err
	}
	if n.Host == nil || on && len(n.OSDs) == 0 {
		return nil, noOSDs()
	}
	if _, err := nodessh.NodeName(*n.Host); err != nil {
		return nil, bad("Invalid CRUSH host name")
	}
	return n, nil
}

func setNoout(r *request) error {
	n, err := r.flagged(true)
	if err != nil {
		return err
	}
	o, err := r.body()
	if err != nil {
		return err
	}
	force := o["force"] == true
	if !force {
		if v := r.mayStop(n.via, n.ids); !v.OK {
			why := noVerdict
			if v.known() {
				why = fmt.Sprintf("Stopping the OSDs of this node would take %s PG(s) offline", loose.Text(v.Affected))
			}
			return coded(http.StatusConflict, "not_ok_to_stop", why, Row{"okToStop": v})
		}
	}
	return r.runGroupFlag(n, true, Row{"forced": force})
}

func clearNoout(r *request) error {
	n, err := r.flagged(false)
	if err != nil {
		return err
	}
	force := r.query("force") == "1"
	down, names := []int{}, []string{}
	for _, o := range n.OSDs {
		if o.Status != "up" {
			down, names = append(down, o.ID), append(names, fmt.Sprintf("osd.%d", o.ID))
		}
	}
	if !force && len(down) > 0 {
		return coded(http.StatusConflict, "osds_down", "OSD(s) "+strings.Join(names, ", ")+" of this node are not up yet: noout kept", Row{"osds": down})
	}
	return r.runGroupFlag(n, false, Row{"forced": force, "osdsDown": down})
}

func (r *request) runGroupFlag(n *nodeFlags, on bool, more Row) error {
	command := groupFlag("noout", *n.Host, on)
	result, err := r.command(n.via, nodessh.OpCephFlag, nodessh.AsRoot(command))
	if err != nil {
		return err
	}
	if !result.Success {
		r.Log.Error("ceph: a flag was not set", "connection", r.id, "node", r.node, "error", result.Error)
		return &api.Refusal{Status: http.StatusInternalServerError, Body: Row{"error": "The Ceph command failed on the node", "hint": byHand(command)}}
	}
	more["success"], more["crushHost"], more["osds"], more["output"] = true, *n.Host, n.ids, result.Output
	return r.JSON(http.StatusOK, more)
}
