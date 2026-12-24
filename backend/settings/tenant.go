package settings

import (
	"encoding/json"
	"math"
	"net/http"
	"regexp"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/settings/schema"
)

// greenDefaults are the figures for energy use and emissions: euros and kg of
// CO2 per kWh, watts, and kg of CO2 for things people know.
const greenDefaults = `{
	"pue": 1.4, "electricityPrice": 0.18, "currency": "EUR", "co2Country": "france", "co2Factor": 0.052,
	"co2Factors": {"france": 0.052, "germany": 0.385, "usa": 0.417, "uk": 0.233, "spain": 0.210, "italy": 0.330, "poland": 0.650,
		"south_korea": 0.415, "sweden": 0.045, "norway": 0.020, "europe_avg": 0.276, "world_avg": 0.475, "custom": 0.052},
	"serverSpecs": {"mode": "auto", "avgCoresPerServer": 64, "avgRamPerServer": 256, "avgStoragePerServer": 4, "tdpPerCore": 10,
		"wattsPerGbRam": 0.375, "wattsPerTbStorage": 6, "storageType": "mixed", "overheadPerServer": 50, "servers": []},
	"equivalences": {"kmVoiture": 0.193, "arbreParAn": 25, "chargeSmartphone": 0.0085, "trainKm": 0.003, "avionKm": 0.255},
	"display": {"showCost": true, "showCo2": true, "showEquivalences": true, "showScore": true}
}`

// defaults returns a fresh copy of an object written as JSON.
func defaults(text string) map[string]any {
	var v map[string]any
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		panic(err)
	}
	return v
}

func getGreen(c *api.Call) error {
	if err := c.CanGlobally(Permission); err != nil {
		return err
	}
	saved, _, err := Get(c.Context(), c.DB, "green", c.Caller.Tenant)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{Spread(defaults(greenDefaults), saved)})
}

func putGreen(c *api.Call) error {
	if err := c.CanGlobally(Permission); err != nil {
		return err
	}
	body, err := Body(c)
	if err != nil {
		return err
	}
	if err := Set(c.Context(), c.DB, "green", c.Caller.Tenant, Spread(defaults(greenDefaults), body)); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, success{true})
}

// thresholdDefaults say when an alert is raised. 0 mostly turns a check off.
const thresholdDefaults = `{
	"cpu_warning": 80, "cpu_critical": 90, "memory_warning": 80, "memory_critical": 90, "storage_warning": 80, "storage_critical": 90,
	"snapshot_max_age_days": 7, "snapshot_exclude_pattern": "", "recovery_margin": 5, "recovery_confirmations": 3,
	"osd_latency_warning": 0, "osd_latency_critical": 250, "ceph_noout_max_hours": 8, "ceph_noout_orphan_minutes": 30,
	"disk_latency_warning": 0, "disk_latency_critical": 100, "disk_latency_window_minutes": 5, "disk_latency_peak_warning": 0,
	"disk_latency_peak_critical": 500, "disk_latency_retention_days": 7, "ceph_metrics_retention_days": 30, "disk_latency_collection": 1,
	"metrics_retention_days": 14, "metrics_interval_seconds": 60, "replication_rpo_grace_percent": 25, "replication_failure_alerts": 1,
	"backup_coverage_grace_hours": 24, "backup_coverage_exclude_tag": "no-backup", "backup_coverage_alerts": 0,
	"sflow_telemetry_alerts": 1, "sflow_telemetry_timeout_seconds": 0, "sflow_telemetry_grace_seconds": 300
}`

var tag = regexp.MustCompile(`^(?:[a-z0-9_][a-z0-9_+.-]*)?$`)

// thresholds keeps the values of the right kind and brings them in bounds.
func thresholds(raw any) map[string]any {
	t := defaults(thresholdDefaults)
	given, ok := raw.(map[string]any)
	if !ok {
		return t
	}
	for key, value := range t {
		switch v := given[key].(type) {
		case string:
			if _, text := value.(string); text {
				t[key] = schema.Trim(v)
			}
		case float64:
			if _, number := value.(float64); number {
				t[key] = v
			}
		}
	}
	whole := func(key string, low, high float64) {
		t[key] = min(high, max(low, math.Trunc(t[key].(float64))))
	}
	whole("backup_coverage_grace_hours", 0, 8760)
	for _, key := range []string{"sflow_telemetry_timeout_seconds", "sflow_telemetry_grace_seconds", "ceph_noout_max_hours", "ceph_noout_orphan_minutes"} {
		whole(key, 0, math.MaxFloat64)
	}
	whole("metrics_retention_days", 1, 365)
	whole("ceph_metrics_retention_days", 1, 365)
	exclude := strings.ToLower(t["backup_coverage_exclude_tag"].(string))
	if !tag.MatchString(exclude) {
		exclude = "no-backup"
	}
	t["backup_coverage_exclude_tag"] = exclude
	return t
}

func getThresholds(c *api.Call) error {
	if err := c.CanGlobally(Permission); err != nil {
		return err
	}
	saved, _, err := Get(c.Context(), c.DB, "alert_thresholds", c.Caller.Tenant)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, thresholds(saved))
}

// putThresholds stores them. Node also sends those of the provider to the
// orchestrator, when there is one.
func putThresholds(c *api.Call) error {
	if err := c.CanGlobally(Permission); err != nil {
		return err
	}
	body, err := Body(c)
	if err != nil {
		return err
	}
	t := thresholds(body)
	if err := Set(c.Context(), c.DB, "alert_thresholds", c.Caller.Tenant, t); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, t)
}
