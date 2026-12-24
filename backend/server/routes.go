package server

import (
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/favorites"
)

// routes adds the routes of each area. An area in its own file appends to it
// in init.
var routes = []func(*api.Kit){favorites.Register}
