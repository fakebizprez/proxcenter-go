package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/cluster"
	"github.com/fakebizprez/proxcenter-go/backend/ha"
)

func init() { routes = append(routes, cluster.Register, ha.Register) }
