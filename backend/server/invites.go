package server

import "github.com/fakebizprez/proxcenter-go/backend/invites"

func init() { routes = append(routes, invites.Register) }
