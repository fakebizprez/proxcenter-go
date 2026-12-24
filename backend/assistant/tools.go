package assistant

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"slices"
)

//go:embed tools.json
var toolText []byte

// tool is something the model can call. Those in tools.json only read. What the
// model proposes to change comes from proposeTools.
type tool struct {
	name, description string
	parameters        json.RawMessage // a JSON Schema
	arguments         []string        // the names in it
	run               func(*question, args) (*result, error)
}

func (t tool) takes(argument string) bool {
	return len(t.arguments) == 0 || slices.Contains(t.arguments, argument)
}

func find(tools []tool, name string) *tool {
	if i := slices.IndexFunc(tools, func(t tool) bool { return t.name == name }); i >= 0 {
		return &tools[i]
	}
	return nil
}

func newTool(name, description string, parameters json.RawMessage, run func(*question, args) (*result, error)) tool {
	var schema struct{ Properties json.RawMessage }
	var short bytes.Buffer
	if run == nil || json.Compact(&short, parameters) != nil || json.Unmarshal(parameters, &schema) != nil {
		panic("assistant: the tool " + name + " is not complete")
	}
	return tool{name, description, short.Bytes(), readArgs(schema.Properties).names, run}
}

// readers are the tools that only read, in the order the model gets them: small
// models look at the first ones most.
var readers = func() []tool {
	var all []struct {
		Name, Description string
		Parameters        json.RawMessage
	}
	if err := json.Unmarshal(toolText, &all); err != nil {
		panic(err)
	}
	run := map[string]func(*question, args) (*result, error){
		"list_hosts": listHosts, "list_guests": listGuests, "rank_guest_hardware": rankGuests, "get_capacity": getCapacity, "simulate_migration": simulateMigration, "list_alerts": listAlerts,
		"list_tasks": listTasks, "list_changes": listChanges, "list_migrations": listMigrations, "get_vdc_quotas": getVDCQuotas, "get_health_trend": getHealthTrend,
		"get_drs_status": getDRSStatus, "get_site_recovery_status": getSiteRecovery, "get_guest_hardware": getGuestHardware, "get_node_hardware": getNodeHardware, "rank_storage": rankStorage,
		"get_backup_coverage": getBackupCoverage, "get_ha_status": getHAStatus, "get_ceph_status": getCephStatus, "list_ceph_osds": listCephOSDs, "get_host_maintenance": getHostMaintenance,
		"get_gpus": getGPUs, "get_metrics_history": getMetricsHistory, "forecast_capacity": forecastCapacity, "get_cve_exposure": getCVEExposure,
	}
	out := make([]tool, len(all))
	for i, t := range all {
		out[i] = newTool(t.Name, t.Description, t.Parameters, run[t.Name])
	}
	return out
}()
