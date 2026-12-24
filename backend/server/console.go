package server

import "github.com/fakebizprez/proxcenter-go/backend/console"

func init() { routes = append(routes, console.Register) }
