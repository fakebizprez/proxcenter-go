package server

import "github.com/fakebizprez/proxcenter-go/backend/updates"

func init() { routes = append(routes, updates.Register) }
