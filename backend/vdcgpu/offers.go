package vdcgpu

import (
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/gpu"
)

// offer is a model a vDC can get, with the cards that nobody has now.
type offer struct {
	Kind    string `json:"kind"`
	Model   string `json:"modelKey"`
	Name    string `json:"modelName"`
	Profile string `json:"profileName"`
	Memory  *int   `json:"fbMemory"`
	Free    int    `json:"freeNow"`
}

func offers(inv *gpu.Inventory) []offer {
	out := []offer{}
	for i := range inv.Cards {
		d := &inv.Cards[i]
		if !d.IsGPU() || d.Splits() {
			continue
		}
		at := slices.IndexFunc(out, func(o offer) bool { return o.Model == d.Model() })
		if at < 0 {
			at = len(out)
			out = append(out, offer{Kind: "whole", Model: d.Model(), Name: d.Title()})
		}
		if !slices.ContainsFunc(inv.Held, func(h gpu.Held) bool { return h.Card == d }) {
			out[at].Free++
		}
	}
	return out
}

// capacity is what a cluster has of a model. Partial means that the memory of
// some card is not known.
type capacity struct {
	Model   string `json:"modelKey"`
	Name    string `json:"modelName"`
	Memory  int    `json:"fbTotal"`
	Whole   int    `json:"wholeCards"`
	Partial bool   `json:"partial"`
}

func capacities(inv *gpu.Inventory) []capacity {
	out := []capacity{}
	for _, split := range []bool{true, false} {
		for i := range inv.Cards {
			d := &inv.Cards[i]
			if !d.IsGPU() || d.Splits() != split {
				continue
			}
			at := slices.IndexFunc(out, func(c capacity) bool { return c.Model == d.Model() })
			if at < 0 {
				at = len(out)
				out = append(out, capacity{Model: d.Model(), Name: d.Title()})
			}
			if split {
				out[at].Partial = true
			} else {
				out[at].Whole++
			}
		}
	}
	return out
}
