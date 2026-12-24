package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/k8sbricks"
	"github.com/fakebizprez/proxcenter-go/backend/k8scosts"
	"github.com/fakebizprez/proxcenter-go/backend/k8setcd"
	"github.com/fakebizprez/proxcenter-go/backend/k8shelm"
	"github.com/fakebizprez/proxcenter-go/backend/k8skyverno"
	"github.com/fakebizprez/proxcenter-go/backend/k8smetrics"
	"github.com/fakebizprez/proxcenter-go/backend/k8snetwork"
	"github.com/fakebizprez/proxcenter-go/backend/k8snodes"
	"github.com/fakebizprez/proxcenter-go/backend/k8stopology"
	"github.com/fakebizprez/proxcenter-go/backend/k8svelero"
	"github.com/fakebizprez/proxcenter-go/backend/k8sviews"
)

func init() {
	routes = append(routes, k8sviews.Register, k8shelm.Register, k8smetrics.Register, k8scosts.Register, k8skyverno.Register, k8snetwork.Register,
		k8snodes.Register, k8sbricks.Register, k8svelero.Register, k8setcd.Register, k8stopology.Register)
}
