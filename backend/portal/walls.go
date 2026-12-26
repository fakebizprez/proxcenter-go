package portal

const wallRoute = guestRoute + "/walls"

// wall is what protects a machine and others from it, see docs/guest-walls.md.
type wall struct {
	// ClusterFirewall is on or off, or empty when nobody could ask.
	ClusterFirewall string
}

func (v *visit) wall(m machine) (wall, *problem) {
	answer, no := ask[data[wall]](v, get(m.path("/walls")...))
	return answer.Data, no
}
