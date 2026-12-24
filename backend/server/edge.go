package server

import (
	"net/http"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/certs"
	"github.com/fakebizprez/proxcenter-go/backend/edge"
)

func init() {
	routes = append(routes, func(k *api.Kit) { certs.Register(k, listeners(k)) })
}

// listeners returns the listeners of the server.
func listeners(k *api.Kit) *edge.Edge {
	return api.Shared(k, func() *edge.Edge {
		return edge.New(k.Log, k.Getenv, func() bool { return k.Keys.Err() != nil }, http.HandlerFunc(k.Answer))
	})
}
