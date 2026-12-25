package server

import "github.com/fakebizprez/proxcenter-go/backend/changelog"

func init() { routes = append(routes, changelog.Register) }
