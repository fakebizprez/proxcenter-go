package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/k8saccess"
	"github.com/fakebizprez/proxcenter-go/backend/k8sclusters"
	"github.com/fakebizprez/proxcenter-go/backend/k8sobjects"
	"github.com/fakebizprez/proxcenter-go/backend/k8spods"
	"github.com/fakebizprez/proxcenter-go/backend/k8sprojects"
	"github.com/fakebizprez/proxcenter-go/backend/k8sregistry"
	"github.com/fakebizprez/proxcenter-go/backend/k8ssettings"
	"github.com/fakebizprez/proxcenter-go/backend/k8stargets"
)

func init() {
	routes = append(routes, k8sclusters.Register, k8saccess.Register, k8sobjects.Register, k8sprojects.Register, k8spods.Register, k8sregistry.Register, k8ssettings.Register, k8stargets.Register)
}
