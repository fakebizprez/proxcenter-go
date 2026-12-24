package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/hostkeys"
	"github.com/fakebizprez/proxcenter-go/backend/securenotes"
)

func init() {
	routes = append(routes, firewall.Register, hostkeys.Register, securenotes.Register)
}
