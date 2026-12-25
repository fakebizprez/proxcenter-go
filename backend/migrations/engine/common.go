package engine

import "sync"

// common is something on a node that several jobs use: a mounted share, or the key
// of a host among those that root knows. The last one cleans it up, and only when
// a job made it.
type common struct {
	mu    sync.Mutex
	users int
	ours  bool
}

// commonOf returns the common thing of a name.
func (e *Engine) commonOf(name string) *common {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.commons[name] == nil {
		e.commons[name] = &common{}
	}
	return e.commons[name]
}

// enter counts a user. ready prepares the thing, and says whether it made it. It
// is not called while others use what a job made.
func (c *common) enter(ready func() (made bool, err error)) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.users == 0 || !c.ours {
		made, err := ready()
		if err != nil {
			return err
		}
		c.ours = made
	}
	c.users++
	return nil
}

// leave ends the use, and has the last user clean up.
func (c *common) leave(clean func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.users--; c.users == 0 && c.ours {
		clean()
		c.ours = false
	}
}
