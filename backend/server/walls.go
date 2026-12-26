package server

import "github.com/fakebizprez/proxcenter-go/backend/walls"

func init() { routes = append(routes, walls.Register) }
