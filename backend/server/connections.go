package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/clusters"
	"github.com/fakebizprez/proxcenter-go/backend/connections"
)

func init() { routes = append(routes, connections.Register, clusters.Register) }
