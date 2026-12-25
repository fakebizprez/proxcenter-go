package server

import "github.com/fakebizprez/proxcenter-go/backend/weaknesses"

func init() { routes = append(routes, weaknesses.Register) }
