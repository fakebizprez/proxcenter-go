package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/coverage"
	"github.com/fakebizprez/proxcenter-go/backend/filerestore"
	"github.com/fakebizprez/proxcenter-go/backend/pbs"
)

func init() { routes = append(routes, pbs.Register, coverage.Register, filerestore.Register) }
