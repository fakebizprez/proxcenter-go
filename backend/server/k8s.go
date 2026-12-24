package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/k8saccess"
	"github.com/fakebizprez/proxcenter-go/backend/k8sclusters"
)

func init() {
	routes = append(routes, k8sclusters.Register, k8saccess.Register)
}
