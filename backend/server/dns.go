package server

import "github.com/fakebizprez/proxcenter-go/backend/tenantdns"

func init() { routes = append(routes, tenantdns.Register) }
