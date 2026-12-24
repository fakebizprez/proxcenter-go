package server

import "github.com/fakebizprez/proxcenter-go/backend/vdcgpu"

func init() { routes = append(routes, vdcgpu.Register) }
