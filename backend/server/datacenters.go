package server

import "github.com/fakebizprez/proxcenter-go/backend/datacenter"

func init() { routes = append(routes, datacenter.Register) }
