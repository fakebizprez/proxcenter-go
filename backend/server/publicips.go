package server

import "github.com/fakebizprez/proxcenter-go/backend/publicips"

func init() { routes = append(routes, publicips.Register) }
