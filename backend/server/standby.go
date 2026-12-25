package server

import "github.com/fakebizprez/proxcenter-go/backend/standby"

func init() { routes = append(routes, standby.Register) }
