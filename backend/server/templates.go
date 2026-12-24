package server

import "github.com/fakebizprez/proxcenter-go/backend/templates"

func init() { routes = append(routes, templates.Register) }
