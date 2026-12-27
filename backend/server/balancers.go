package server

import "github.com/fakebizprez/proxcenter-go/backend/balancers"

func init() { routes = append(routes, balancers.Register) }
