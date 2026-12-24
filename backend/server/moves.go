package server

import "github.com/fakebizprez/proxcenter-go/backend/moves"

func init() { routes = append(routes, moves.Register) }
