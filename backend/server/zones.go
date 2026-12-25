package server

import "github.com/fakebizprez/proxcenter-go/backend/zones"

func init() { routes = append(routes, zones.Register) }
