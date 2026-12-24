package server

import "github.com/fakebizprez/proxcenter-go/backend/signin"

func init() { routes = append(routes, signin.Register) }
