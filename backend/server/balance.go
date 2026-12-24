package server

import "github.com/fakebizprez/proxcenter-go/backend/balance"

func init() { routes = append(routes, balance.Register) }
