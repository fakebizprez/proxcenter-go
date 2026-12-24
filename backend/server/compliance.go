package server

import "github.com/fakebizprez/proxcenter-go/backend/compliance"

func init() { routes = append(routes, compliance.Register) }
