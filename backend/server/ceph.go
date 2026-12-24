package server

import "github.com/fakebizprez/proxcenter-go/backend/ceph"

func init() { routes = append(routes, ceph.Register) }
