package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/dashboard"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/hosts"
	"github.com/fakebizprez/proxcenter-go/backend/inventory"
	"github.com/fakebizprez/proxcenter-go/backend/resources"
	"github.com/fakebizprez/proxcenter-go/backend/sla"
	"github.com/fakebizprez/proxcenter-go/backend/tasks"
)

func init() {
	routes = append(routes, dashboard.Register, fleet.Register, hosts.Register, inventory.Register, resources.Register, sla.Register, tasks.Register)
}
