package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/backupjobs"
	"github.com/fakebizprez/proxcenter-go/backend/cluster"
	"github.com/fakebizprez/proxcenter-go/backend/ha"
)

func init() { routes = append(routes, backupjobs.Register, cluster.Register, ha.Register) }
