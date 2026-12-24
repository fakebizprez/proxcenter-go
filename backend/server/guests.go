package server

import "github.com/fakebizprez/proxcenter-go/backend/guests"

func init() { routes = append(routes, guests.Register) }
