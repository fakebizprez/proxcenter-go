package server

import "github.com/fakebizprez/proxcenter-go/backend/databases"

func init() { routes = append(routes, databases.Register) }
