package server

import "github.com/fakebizprez/proxcenter-go/backend/hypervisors"

func init() { routes = append(routes, hypervisors.Register) }
