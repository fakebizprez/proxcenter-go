package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/dashboard"
	"github.com/fakebizprez/proxcenter-go/backend/hosts"
	"github.com/fakebizprez/proxcenter-go/backend/sla"
	"github.com/fakebizprez/proxcenter-go/backend/tasks"
)

func init() {
	routes = append(routes, dashboard.Register, hosts.Register, sla.Register, tasks.Register)
}
