package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/k8sbuild"
	"github.com/fakebizprez/proxcenter-go/backend/k8scharts"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfleet"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
)

func init() {
	routes = append(routes, k8sruns.Register, k8scharts.Register, k8sbuild.Register, k8sfleet.Register)
}
