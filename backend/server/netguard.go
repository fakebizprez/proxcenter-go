package server

import "github.com/fakebizprez/proxcenter-go/backend/netguard"

func init() { routes = append(routes, netguard.Register) }
