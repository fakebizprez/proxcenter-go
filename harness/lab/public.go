package lab

// Quorum lets a cluster lose its quorum, or find it again. Without one it answers
// questions and changes nothing, as pmxcfs does.
func (c *Cluster) Quorum(on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.split = !on
}

func (c *Cluster) lost() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.split
}

// Wire gives a node interfaces of its own, beside those that every node has.
func (c *Cluster) Wire(node string, interfaces ...map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.sdn().node(node)
	for _, row := range interfaces {
		name := row["iface"].(string)
		n.running[name], n.staged[name] = row, row
	}
}
