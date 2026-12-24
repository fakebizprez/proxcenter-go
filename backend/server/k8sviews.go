package server

import "github.com/fakebizprez/proxcenter-go/backend/k8sviews"

func init() { routes = append(routes, k8sviews.Register) }
