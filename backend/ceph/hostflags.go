package ceph

// HostFlags lists the flags that are set for the host of a node, such as noout.
// status is the answer of /cluster/ceph/status.
func HostFlags(status any, node string) []string { return scopedFlags(status).of(node) }
