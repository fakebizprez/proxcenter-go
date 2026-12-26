package mcp

import "sync"

const (
	perToken  = 4 // tools at once
	perTenant = 8 // so that one cannot take the room of all others
	forAll    = 32
)

// room counts the tools that are at work.
type room struct {
	mu  sync.Mutex
	all int
	of  map[string]int // by token and by tenant
}

// place is that of one tool. It is given back once the tool has answered and
// every route that it asked has returned: a change goes on after its answer when
// it takes too long, or when the client has left.
type place struct {
	*room
	token, tenant string
	needed        int // by how many
}

// enter takes a place for a tool, or returns nil when there is none.
func (r *room) enter(token, tenant string) *place {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := &place{room: r, token: "token " + token, tenant: "tenant " + tenant, needed: 1}
	if r.all >= forAll || r.of[p.token] >= perToken || r.of[p.tenant] >= perTenant {
		return nil
	}
	if r.of == nil {
		r.of = map[string]int{}
	}
	r.all++
	r.of[p.token]++
	r.of[p.tenant]++
	return p
}

// stay keeps the place until leave is called once more.
func (p *place) stay() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.needed++
}

func (p *place) leave() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.needed--; p.needed > 0 {
		return
	}
	p.all--
	for _, who := range []string{p.token, p.tenant} {
		if p.of[who]--; p.of[who] == 0 {
			delete(p.of, who)
		}
	}
}
