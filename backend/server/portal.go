package server

import "github.com/fakebizprez/proxcenter-go/backend/portal"

func init() { routes = append(routes, portal.Register) }
