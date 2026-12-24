package harness

import "strings"

// events reads a live stream as a list of names and values, so that two
// streams compare like other answers, whatever the order of the keys. Anything
// not written exactly as "event: name", "data: json" and an empty line is no
// such stream.
func events(raw string) (any, bool) {
	blocks, ended := strings.CutSuffix(raw, "\n\n")
	if !ended {
		return nil, false
	}
	out := []any{}
	for block := range strings.SplitSeq(blocks, "\n\n") {
		name, data, _ := strings.Cut(block, "\n")
		name, named := strings.CutPrefix(name, "event: ")
		data, filled := strings.CutPrefix(data, "data: ")
		value, err := decode([]byte(data))
		if !named || !filled || err != nil || strings.Contains(data, "\n") {
			return nil, false
		}
		out = append(out, map[string]any{"event": name, "data": value})
	}
	return out, true
}
