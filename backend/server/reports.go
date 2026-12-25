package server

import "github.com/fakebizprez/proxcenter-go/backend/reports"

func init() { routes = append(routes, reports.Register) }
