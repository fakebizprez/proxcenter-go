package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/k8saccess"
	"github.com/fakebizprez/proxcenter-go/backend/k8sclusters"
	"github.com/fakebizprez/proxcenter-go/backend/k8sobjects"
	"github.com/fakebizprez/proxcenter-go/backend/k8spods"
	"github.com/fakebizprez/proxcenter-go/backend/k8sprojects"
)

func init() {
	routes = append(routes, k8sclusters.Register, k8saccess.Register, k8sobjects.Register, k8sprojects.Register, k8spods.Register)
}
