package server

import "github.com/fakebizprez/proxcenter-go/backend/mcp"

func init() { routes = append(routes, mcp.Register) }
