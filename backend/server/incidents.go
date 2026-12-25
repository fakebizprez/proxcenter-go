package server

import "github.com/fakebizprez/proxcenter-go/backend/incidents"

func init() { routes = append(routes, incidents.Register) }
