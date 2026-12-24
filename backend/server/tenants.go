package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/tenants"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

func init() { routes = append(routes, tenants.Register, vdc.Register) }
