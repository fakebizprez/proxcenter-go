package settings

import (
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
)

const path = "/api/v1/settings/"

// Register adds the routes.
func Register(k *api.Kit) {
	add := func(name, resource string, get, put func(*api.Call) error) {
		k.Path(path+name, map[string]api.Route{
			"GET": {Do: get},
			"PUT": {Do: put, Audit: &audit.Route{Category: "settings", ResourceType: resource}},
		})
	}
	add("green", "green", getGreen, putGreen)
	add("alerts/thresholds", "threshold", getThresholds, putThresholds)
	add("map", "map", getMap, putMap)
	add("reports-template", "reports_template", getReport, putReport)
	add("appearance", "appearance", getAppearance, putAppearance)
	add("ai", "ai", getAssistant, putAssistant)
	add("ai-actions", "ai_actions", getActions, putActions)
	add("guest-file-restore", "guest_file_restore", fileRestore.get, fileRestore.put)
	add("vdc-moves", "vdc_move_settings", vdcMoves.get, vdcMoves.put)
	add("vdc-usage-history", "vdc_usage_history", usageHistory.get, usageHistory.put)
}
