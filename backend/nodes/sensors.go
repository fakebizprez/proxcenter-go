package nodes

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// chipRoles tells what the chips of the kernel measure.
var chipRoles = map[string]string{
	"k10temp": "cpu", "zenpower": "cpu", "coretemp": "cpu", "cpu_thermal": "cpu", "acpitz": "board",
	"nvme": "disk", "drivetemp": "disk", "spd5118": "memory", "jc42": "memory",
}

var roleOrder = []string{"cpu", "board", "memory", "disk", "other"}

type sensor struct {
	ID      string  `json:"id"`
	Chip    string  `json:"chip"`
	Label   string  `json:"label"`
	Celsius float64 `json:"celsius"`
	Role    string  `json:"role"`
}

type roleSummary struct {
	Role  string  `json:"role"`
	Max   float64 `json:"max"`
	Count int     `json:"count"`
}

var (
	sensorLine = regexp.MustCompile(`^/sys/class/hwmon/(hwmon\d+)/([^:]+):(.*)$`)
	sensorFile = regexp.MustCompile(`^(temp\d+)_(label|input)$`)
)

// sensorsIn reads the temperatures in the output of nodessh.SensorsCommand.
func sensorsIn(output string) any {
	var (
		chips, labels = map[string]string{}, map[string]string{}
		found         []sensor // with the file in Label and thousandths in Celsius
	)
	for line := range strings.SplitSeq(strings.ReplaceAll(output, "\r", "\n"), "\n") {
		m := sensorLine.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		id, value := m[1], strings.TrimSpace(m[3])
		if m[2] == "name" {
			if value != "" {
				chips[id] = value
			}
			continue
		}
		f := sensorFile.FindStringSubmatch(m[2])
		switch {
		case f == nil:
		case f[2] == "label":
			if value != "" {
				labels[id+"/"+f[1]] = value
			}
		default:
			if n, err := strconv.ParseFloat(value, 64); err == nil {
				found = append(found, sensor{ID: id, Label: f[1], Celsius: n})
			}
		}
	}
	readings := []sensor{}
	for _, s := range found {
		s.Chip, s.Celsius = chips[s.ID], loose.Round(s.Celsius/1000, 1)
		if s.Chip == "" || s.Celsius < 1 || s.Celsius > 150 { // a sensor that is not connected
			continue
		}
		s.Role = cmp.Or(chipRoles[s.Chip], "other")
		s.Label = cmp.Or(labels[s.ID+"/"+s.Label], s.Label)
		readings = append(readings, s)
	}
	if len(readings) == 0 {
		return map[string]any{"available": false, "reason": "no-sensors"}
	}
	slices.SortStableFunc(readings, func(a, b sensor) int {
		return cmp.Or(cmp.Compare(slices.Index(roleOrder, a.Role), slices.Index(roleOrder, b.Role)), natural(a.ID, b.ID), natural(a.Label, b.Label))
	})
	byRole, hottest := []roleSummary{}, readings[0]
	for _, s := range readings {
		if s.Celsius > hottest.Celsius {
			hottest = s
		}
		if n := len(byRole); n == 0 || byRole[n-1].Role != s.Role {
			byRole = append(byRole, roleSummary{Role: s.Role, Max: s.Celsius})
		}
		last := &byRole[len(byRole)-1]
		last.Count, last.Max = last.Count+1, max(last.Max, s.Celsius)
	}
	return map[string]any{"available": true, "readings": readings, "byRole": byRole, "hottest": hottest}
}

var digits = regexp.MustCompile(`\d+|\D+`)

// natural compares texts with the numbers in them as numbers: temp2 comes before
// temp10.
func natural(a, b string) int {
	x, y := digits.FindAllString(a, -1), digits.FindAllString(b, -1)
	for i := range min(len(x), len(y)) {
		m, notA := strconv.ParseUint(x[i], 10, 64)
		n, notB := strconv.ParseUint(y[i], 10, 64)
		c := loose.Compare(x[i], y[i])
		if notA == nil && notB == nil {
			c = cmp.Compare(m, n)
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(x), len(y))
}
