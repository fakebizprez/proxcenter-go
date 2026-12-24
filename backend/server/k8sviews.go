package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/k8scosts"
	"github.com/fakebizprez/proxcenter-go/backend/k8shelm"
	"github.com/fakebizprez/proxcenter-go/backend/k8smetrics"
	"github.com/fakebizprez/proxcenter-go/backend/k8sviews"
)

func init() {
	routes = append(routes, k8sviews.Register, k8shelm.Register, k8smetrics.Register, k8scosts.Register)
}
