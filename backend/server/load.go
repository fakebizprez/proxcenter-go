package server

import "github.com/fakebizprez/proxcenter-go/backend/loadlog"

func init() { routes = append(routes, loadlog.Register) }
