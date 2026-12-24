package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/branding"
	"github.com/fakebizprez/proxcenter-go/backend/broadcast"
	"github.com/fakebizprez/proxcenter-go/backend/platform"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/syslog"
)

func init() {
	routes = append(routes, settings.Register, broadcast.Register, branding.Register, platform.Register, syslog.Register)
}
