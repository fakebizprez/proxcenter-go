package server

import "github.com/fakebizprez/proxcenter-go/backend/sdn"

func init() { routes = append(routes, sdn.Register) }
