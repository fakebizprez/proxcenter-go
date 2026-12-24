package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/migrations/engine"
)

func init() { routes = append(routes, hypervisors.Register, engine.Register) }
