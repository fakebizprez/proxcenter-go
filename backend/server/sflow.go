package server

import "github.com/fakebizprez/proxcenter-go/backend/sflow"

func init() { routes = append(routes, sflow.Register) }
