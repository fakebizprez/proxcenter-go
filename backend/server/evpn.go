package server

import "github.com/fakebizprez/proxcenter-go/backend/vdcnet"

func init() { routes = append(routes, vdcnet.RegisterEVPN) }
