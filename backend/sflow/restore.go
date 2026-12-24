package sflow

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

const restoreEvery = 10 * time.Minute

var countCollectors = nodessh.AsRoot("ovs-vsctl list sflow") + " 2>/dev/null | grep -c targets || true"

// usable reports whether the stored values may become part of a command.
func (s samples) usable() bool {
	return collectorForm.MatchString(s.Collector) && s.Sampling >= leastSampling && s.Sampling <= mostSampling && s.Polling >= 1 && s.Polling <= longestPoll
}

// restore sets the samples again on nodes that lost them. Open vSwitch forgets
// them when a node starts or makes its bridges again. Only a node that says it
// has no collector is changed, never one that does not answer.
//
// Several servers may do this at once: setting the same samples twice changes
// nothing. Ported from lib/sflow/reconciler.ts. What Node tells the
// orchestrator there, nobody hears here.
func restore(ctx context.Context, k *api.Kit) {
	checked, again, failed, err := restoreAll(ctx, k)
	if err != nil && ctx.Err() == nil {
		k.Log.Error("cannot set sFlow again", "error", err)
	}
	if again > 0 || failed > 0 {
		k.Log.Info("set sFlow again on nodes that lost it", "checked", checked, "set", again, "failed", failed)
	}
}

func restoreAll(ctx context.Context, k *api.Kit) (checked, again, failed int, err error) {
	rows, err := k.DB.Query(ctx, `SELECT tenant_id, value FROM settings WHERE key = $1 ORDER BY tenant_id`, desired)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("read what is wanted: %w", err)
	}
	type wish struct {
		Tenant string
		Value  json.RawMessage
	}
	wishes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[wish])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("read what is wanted: %w", err)
	}
	for _, w := range wishes {
		var s samples
		if json.Unmarshal(w.Value, &s) != nil || !s.usable() {
			continue
		}
		_, open, err := connections(ctx, k, w.Tenant)
		if err != nil {
			return checked, again, failed, err
		}
		nodes, err := hosts(ctx, k, w.Tenant)
		if err != nil {
			return checked, again, failed, err
		}
		for _, h := range nodes {
			if !slices.Contains(open, h.Connection) {
				continue
			}
			r, err := k.SSH.Run(ctx, h.Connection, h.target(), nodessh.Command{Op: nodessh.OpSFlowProbe, Line: countCollectors})
			if ctx.Err() != nil {
				return checked, again, failed, nil
			}
			if err != nil || !r.Success {
				continue
			}
			checked++
			if n, _ := strconv.Atoi(strings.TrimSpace(r.Output)); n > 0 {
				continue
			}
			switch bridges, problem := s.apply(ctx, k.SSH, h); {
			case problem == "":
				again++
			case bridges > 0 || problem != noBridge:
				failed++
				k.Log.Warn("cannot set sFlow again", "connection", h.Connection, "node", h.Node, "error", problem)
			}
		}
	}
	return checked, again, failed, nil
}
