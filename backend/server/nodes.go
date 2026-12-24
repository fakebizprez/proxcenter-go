package server

import "github.com/fakebizprez/proxcenter-go/backend/nodes"

func init() { routes = append(routes, nodes.Register) }
