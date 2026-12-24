package ceph

import (
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

const noVerdict = "Ceph could not be asked whether stopping is safe"

// verdict is what Ceph says about stopping OSDs. Message is set when it could
// not be asked, which never counts as safe.
type verdict struct {
	OK       bool    `json:"ok"`
	OSDs     []int   `json:"osds"`
	Fine     float64 `json:"numOkPgs"`
	Affected float64 `json:"numNotOkPgs"`
	Message  *string `json:"message"`
}

func unknown(osds []int, why string) verdict { return verdict{OSDs: osds, Message: &why} }

func (v verdict) known() bool { return v.Message == nil }

var groupCount = regexp.MustCompile(`(?i)(\d+)\s+PGs?\b`)

// mayAct asks through Proxmox whether an action on one OSD is safe. The action
// is "stop" or "destroy".
func (r *request) mayAct(node string, id int, action string) verdict {
	answer, err := r.get(at(node, "/ceph/cmd-safety?service=osd&id="+strconv.Itoa(id)+"&action="+action))
	safe, ok := rec(answer)["safe"].(bool)
	if err != nil || !ok {
		r.Log.Warn("ceph: no verdict on an OSD", "connection", r.id, "osd", id, "action", action, "error", err)
		return unknown([]int{id}, noVerdict)
	}
	v := verdict{OK: safe, OSDs: []int{id}}
	if m := groupCount.FindStringSubmatch(text(rec(answer)["status"])); !safe && m != nil {
		v.Affected, _ = strconv.ParseFloat(m[1], 64)
	}
	return v
}

// mayStop asks over SSH about all OSDs of a host at once.
func (r *request) mayStop(node string, ids []int) verdict {
	words := make([]string, len(ids))
	for i, id := range ids {
		words[i] = strconv.Itoa(id)
	}
	result, err := r.command(node, nodessh.OpCephOKToStop, nodessh.AsRoot("ceph osd ok-to-stop "+strings.Join(words, " ")+" -f json")+" 2>/dev/null; true")
	if err == nil && !result.Success {
		err = errors.New(result.Error)
	}
	v, ok := parseVerdict(result.Output)
	if err != nil || !ok {
		r.Log.Warn("ceph: no verdict on a host", "connection", r.id, "node", node, "error", err)
		return unknown(ids, noVerdict)
	}
	return v
}

func (r *request) command(node string, op nodessh.Op, line string) (nodessh.Result, error) {
	s, err := r.shell(node)
	if err != nil {
		return nodessh.Result{}, err
	}
	return s.run(op, line)
}

func parseVerdict(output string) (verdict, bool) {
	from, to := strings.Index(output, "{"), strings.LastIndex(output, "}")
	if from < 0 || to < from {
		return verdict{}, false
	}
	var o Row
	if json.Unmarshal([]byte(output[from:to+1]), &o) != nil {
		return verdict{}, false
	}
	ok, known := o["ok_to_stop"].(bool)
	if !known {
		return verdict{}, false
	}
	v := verdict{OK: ok, OSDs: []int{}}
	for _, id := range list(o["osds"]) {
		if n, ok := loose.Whole(id); ok {
			v.OSDs = append(v.OSDs, n)
		}
	}
	v.Fine, _ = loose.Numeric(o["num_ok_pgs"])
	v.Affected, _ = loose.Numeric(o["num_not_ok_pgs"])
	return v, true
}
