package balance

import (
	"cmp"
	"slices"
)

// What the planner aims for, as shares from 0 to 1. docs/balancing.md says why.
const (
	uneven   = 0.15 // between the fullest and the emptiest node
	idle     = 0.40 // a fullest node below this is left alone
	worth    = 0.03 // what a move must gain
	full     = 0.80 // what a move may bring its target to
	mostMove = 5
	mostAsk  = 20 // questions to Proxmox for the recommendations of a cluster
)

type node struct {
	name string
	size [2]float64 // cores, and bytes of memory
	used [2]float64
	open bool // a guest may go there
}

func (n node) share(what int) float64 {
	if n.size[what] <= 0 {
		return 0
	}
	return n.used[what] / n.size[what]
}

type guest struct {
	kind, vmid, name, node string
	used                   [2]float64
}

var resources = [2]string{"cpu", "memory"}

// answer is what Proxmox says about a move.
type answer struct {
	refused string // why it cannot be made
	note    string // what happens on the way
}

type asker func(g guest, to string) (answer, error)

// Move is one recommendation.
type Move struct {
	VMID   string  `json:"vmid"`
	Name   string  `json:"name"`
	Kind   string  `json:"type"`
	From   string  `json:"from"`
	To     string  `json:"to"`
	For    string  `json:"for"`    // "cpu" or "memory"
	Before float64 `json:"before"` // share of the fuller node
	After  float64 `json:"after"`
	Note   string  `json:"note,omitempty"`
}

// spread returns the fullest and the emptiest open node.
func spread(nodes []node, what int) (high, low int) {
	high, low = -1, -1
	for i, n := range nodes {
		if !n.open {
			continue
		}
		if high < 0 || n.share(what) > nodes[high].share(what) {
			high = i
		}
		if low < 0 || n.share(what) < nodes[low].share(what) {
			low = i
		}
	}
	return high, low
}

func gap(nodes []node, what int) float64 {
	high, low := spread(nodes, what)
	if high < 0 {
		return 0
	}
	return nodes[high].share(what) - nodes[low].share(what)
}

// after returns the nodes as they are once a guest has moved.
func after(nodes []node, g guest, to int) []node {
	out := slices.Clone(nodes)
	for i := range out {
		for what := range resources {
			if out[i].name == g.node {
				out[i].used[what] = max(out[i].used[what]-g.used[what], 0)
			}
			if i == to {
				out[i].used[what] += g.used[what]
			}
		}
	}
	return out
}

// recommend returns moves that make the nodes more even. It moves virtual
// machines only.
func recommend(nodes []node, guests []guest, ask asker) ([]Move, error) {
	guests = slices.Clone(guests)
	moves, asked, moved := []Move{}, 0, map[string]bool{}
	refused := map[[2]string]bool{}
	for len(moves) < mostMove {
		type choice struct {
			guest, to, what int
			gap             float64
		}
		var choices []choice
		// The resource that is most uneven comes first.
		order := []int{0, 1}
		slices.SortFunc(order, func(a, b int) int { return cmp.Compare(gap(nodes, b), gap(nodes, a)) })
		for _, what := range order {
			high, _ := spread(nodes, what)
			now := gap(nodes, what)
			if high < 0 || now < uneven || nodes[high].share(what) < idle {
				continue
			}
			for i, g := range guests {
				if g.node != nodes[high].name || g.kind != "qemu" || moved[g.vmid] {
					continue
				}
				for to, n := range nodes {
					if !n.open || to == high || refused[[2]string{g.vmid, n.name}] {
						continue
					}
					then := after(nodes, g, to)
					other := 1 - what
					if then[to].share(0) > full || then[to].share(1) > full || gap(then, other) > max(gap(nodes, other), uneven) || now-gap(then, what) < worth {
						continue
					}
					choices = append(choices, choice{i, to, what, gap(then, what)})
				}
			}
			if len(choices) > 0 {
				break
			}
		}
		slices.SortStableFunc(choices, func(a, b choice) int { return cmp.Compare(a.gap, b.gap) })
		found := false
		for _, c := range choices {
			if asked == mostAsk {
				break
			}
			asked++
			g, to := guests[c.guest], nodes[c.to].name
			said, err := ask(g, to)
			if err != nil {
				return nil, err
			}
			// A guest with local disks can move, but copying them is no way to
			// spread load.
			if said.refused != "" || said.note != "" {
				refused[[2]string{g.vmid, to}] = true
				continue
			}
			high, _ := spread(nodes, c.what)
			before := nodes[high].share(c.what)
			nodes = after(nodes, g, c.to)
			guests[c.guest].node = to
			moved[g.vmid] = true
			moves = append(moves, Move{VMID: g.vmid, Name: g.name, Kind: g.kind, From: g.node, To: to, For: resources[c.what], Before: before, After: nodes[high].share(c.what)})
			found = true
			break
		}
		if !found {
			break
		}
	}
	return moves, nil
}

// Stuck is a guest that cannot leave.
type Stuck struct {
	VMID   string `json:"vmid"`
	Name   string `json:"name"`
	Kind   string `json:"type"`
	Reason string `json:"reason"`
}

// empty returns where each guest of a node would go. The largest choose first.
func empty(nodes []node, guests []guest, from string, ask asker) ([]Move, []Stuck, error) {
	moves, left := []Move{}, []Stuck{}
	leaving := slices.DeleteFunc(slices.Clone(guests), func(g guest) bool { return g.node != from })
	slices.SortStableFunc(leaving, func(a, b guest) int { return cmp.Compare(b.used[1], a.used[1]) })
	for _, g := range leaving {
		type choice struct {
			to    int
			share float64
		}
		var choices []choice
		for to, n := range nodes {
			if !n.open || n.name == from {
				continue
			}
			then := after(nodes, g, to)
			if share := max(then[to].share(0), then[to].share(1)); share <= full {
				choices = append(choices, choice{to, share})
			}
		}
		slices.SortStableFunc(choices, func(a, b choice) int { return cmp.Compare(a.share, b.share) })
		reason, found := "No other node has room for it.", false
		for _, c := range choices {
			to := nodes[c.to].name
			said, err := ask(g, to)
			if err != nil {
				return nil, nil, err
			}
			if said.refused != "" {
				reason = said.refused
				continue
			}
			nodes = after(nodes, g, c.to)
			moves = append(moves, Move{VMID: g.vmid, Name: g.name, Kind: g.kind, From: from, To: to, For: "empty", After: c.share, Note: said.note})
			found = true
			break
		}
		if !found {
			left = append(left, Stuck{g.vmid, g.name, g.kind, reason})
		}
	}
	return moves, left, nil
}
