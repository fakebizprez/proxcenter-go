package server

import "github.com/fakebizprez/proxcenter-go/backend/provision"

func init() { routes = append(routes, provision.Register) }
