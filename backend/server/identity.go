package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/auditlog"
	"github.com/fakebizprez/proxcenter-go/backend/rbac"
	"github.com/fakebizprez/proxcenter-go/backend/users"
)

func init() {
	routes = append(routes, auditlog.Register, rbac.Register, users.Register)
}
