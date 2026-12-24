package server

import "github.com/fakebizprez/proxcenter-go/backend/showback"

func init() { routes = append(routes, showback.Register) }
