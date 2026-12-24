package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/providerconns"
	"github.com/fakebizprez/proxcenter-go/backend/storagepolicy"
)

func init() { routes = append(routes, providerconns.Register, storagepolicy.Register) }
