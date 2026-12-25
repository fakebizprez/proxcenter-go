package nodessh

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"slices"
	"sync"
)

// Op names the operation a command belongs to. The catalog lists the exact
// commands each one may send.
type Op string

// Operations in the catalog.
const (
	OpSensors       Op = "node.sensors"
	OpPower         Op = "node.power"
	OpToolCheck     Op = "node.tool-check"
	OpMaintenance   Op = "node.ha-maintenance"
	OpUpgrade       Op = "node.upgrade"
	OpUpgradeStatus Op = "node.upgrade-status"
	OpReboot        Op = "node.reboot"
	OpScreenshot    Op = "guest.screenshot"
	OpUnlock        Op = "guest.unlock"
	OpGuestMACs     Op = "guest.macs"
	OpCephFlag      Op = "ceph.group-flag"
	OpCephOKToStop  Op = "ceph.ok-to-stop"
	OpCephProvision Op = "ceph.provision"
	OpSFlowProbe    Op = "sflow.probe"
	OpSFlowSetup    Op = "sflow.configure"
	OpTest          Op = "connection.test"
	OpSudoCheck     Op = "connection.sudo-check"
	OpCompliance    Op = "compliance.audit"
	OpReachability  Op = "vdc.reachability"
	OpConfigStamps  Op = "changes.config-stamps"
)

// Migration operations. Their commands are free-form scripts, so the catalog
// lets them all through: the caller must quote every value.
const (
	OpMigrateVMware Op = "migration.vmware"
	OpMigrateV2V    Op = "migration.v2v"
	OpMigrateXCPng  Op = "migration.xcpng"
	OpMigrateWarm   Op = "migration.warm"
	OpMigrateCommon Op = "migration.common"
)

func (op Op) migration() bool {
	return slices.Contains([]Op{OpMigrateVMware, OpMigrateV2V, OpMigrateXCPng, OpMigrateWarm, OpMigrateCommon}, op)
}

// Operations of our own, which Node does not know. Each has the exact commands.
const (
	OpPackages Op = "node.packages"
	OpCards    Op = "node.graphics-cards"
	OpServer   Op = "backup-server.identity"
	OpGuests   Op = "node.running-guests"
)

var own = map[Op][]string{OpPackages: {PackagesCommand}, OpCards: {CardsCommand}, OpServer: {ServerCommand}, OpGuests: {GuestsCommand}}

// catalog.json is a copy of legacy/frontend/src/lib/ssh/catalog/ssh-catalog.json.
//
//go:embed catalog.json
var catalogJSON []byte

var catalog = sync.OnceValue(func() map[Op][]*regexp.Regexp {
	var file struct {
		Ops map[Op]struct {
			Shapes []struct{ Pattern string }
		}
	}
	if err := json.Unmarshal(catalogJSON, &file); err != nil {
		panic("nodessh: catalog.json: " + err.Error()) // embedded, so the tests would fail first
	}
	out := make(map[Op][]*regexp.Regexp, len(file.Ops))
	for op, spec := range file.Ops {
		out[op] = nil
		for _, s := range spec.Shapes {
			out[op] = append(out[op], regexp.MustCompile("^(?:"+s.Pattern+")$"))
		}
	}
	for op, lines := range own {
		for _, line := range lines {
			out[op] = append(out[op], regexp.MustCompile("^(?:"+regexp.QuoteMeta(line)+")$"))
		}
	}
	return out
})

// Reason is why a command was refused.
type Reason string

// Reasons.
const (
	NoOperation      Reason = "no-operation"
	UnknownOperation Reason = "unknown-operation"
	WrongShape       Reason = "shape"
)

func (r Reason) String() string {
	switch r {
	case NoOperation:
		return "the command names no operation"
	case UnknownOperation:
		return "the operation is not in the catalog"
	}
	return "the command is not a shape of its operation"
}

// judge returns why the command may not run, or "". line is the command as the
// node will get it, with the sudo marks replaced.
func judge(op Op, line string) Reason {
	if op == "" {
		return NoOperation
	}
	if op.migration() {
		return ""
	}
	shapes, known := catalog()[op]
	if op == OpSnippet {
		shapes, known = snippetShapes, true
	}
	if !known {
		return UnknownOperation
	}
	for _, shape := range shapes {
		if shape.MatchString(line) {
			return ""
		}
	}
	return WrongShape
}
