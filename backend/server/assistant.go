package server

import "github.com/fakebizprez/proxcenter-go/backend/assistant"

func init() { routes = append(routes, assistant.Register) }
