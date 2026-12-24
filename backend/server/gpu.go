package server

import "github.com/fakebizprez/proxcenter-go/backend/gpu"

func init() { routes = append(routes, gpu.Register) }
