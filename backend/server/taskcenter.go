package server

import "github.com/fakebizprez/proxcenter-go/backend/tasks"

func init() { routes = append(routes, tasks.RegisterCenter) }
