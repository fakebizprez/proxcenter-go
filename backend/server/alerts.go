package server

import "github.com/fakebizprez/proxcenter-go/backend/alerts"

func init() { routes = append(routes, alerts.Register) }
