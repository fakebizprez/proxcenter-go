package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/drills"
	"github.com/fakebizprez/proxcenter-go/backend/recovery"
	"github.com/fakebizprez/proxcenter-go/backend/replication"
)

func init() {
	routes = append(routes, replication.Register, recovery.Register, drills.Register)
}
