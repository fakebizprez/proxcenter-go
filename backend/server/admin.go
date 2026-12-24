package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/configbackup"
	"github.com/fakebizprez/proxcenter-go/backend/providerconns"
	"github.com/fakebizprez/proxcenter-go/backend/storagepolicy"
	"github.com/fakebizprez/proxcenter-go/backend/vdcadmin"
)

func init() {
	routes = append(routes, providerconns.Register, storagepolicy.Register, vdcadmin.Register, configbackup.Register)
}
