package k8scharts

import (
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

const largeValues = 1 << 20

var errValues = errors.New("invalid_values")

// readValues reads the values people wrote as YAML.
func readValues(text string) (map[string]any, error) {
	if len(text) > largeValues {
		return nil, errValues
	}
	docs, err := k8s.ParseYAML(text)
	if err != nil || len(docs) > 1 {
		return nil, errValues
	}
	if len(docs) == 0 || docs[0] == nil {
		return map[string]any{}, nil
	}
	o, ok := docs[0].(k8s.Object)
	if !ok {
		return nil, errValues
	}
	return numbers(o).(map[string]any), nil
}

// numbers makes numbers of the kind that templates print as they were written.
func numbers(v any) any {
	switch v := v.(type) {
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return n
		}
		f, _ := v.Float64()
		return f
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, inner := range v {
			out[key] = numbers(inner)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, inner := range v {
			out[i] = numbers(inner)
		}
		return out
	}
	return v
}

// misplaced says where a mask stands that hides nothing there.
type misplaced struct{ path string }

func (m *misplaced) Error() string { return "mask_misplaced" }

// mask is that of k8s.Mask, also once YAML read it as a list.
var mask = regexp.MustCompile(`(?i)redacted:[0-9a-f]{8}`)

// restore puts the real values back where people left the mask they were shown.
// shown is real with its masks. A mask in any other place is refused: in another
// field, the value it stands for could be read.
func restore(given, shown, real any, path string) (any, error) {
	switch v := given.(type) {
	case string:
		if !mask.MatchString(v) {
			return v, nil
		}
		if s, ok := shown.(string); ok && s == v {
			if secret, ok := real.(string); !ok || secret != v {
				return real, nil
			}
		}
		return nil, &misplaced{path}
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, inner := range v {
			at := strings.TrimPrefix(path+"."+key, ".")
			if mask.MatchString(key) {
				return nil, &misplaced{at}
			}
			got, err := restore(inner, k8s.At(shown, key), k8s.At(real, key), at)
			if err != nil {
				return nil, err
			}
			out[key] = got
		}
		return out, nil
	case []any:
		masked, _ := shown.([]any)
		under, _ := real.([]any)
		out := make([]any, len(v))
		for i, inner := range v {
			var s, r any
			if i < len(masked) && i < len(under) {
				s, r = masked[i], under[i]
			}
			got, err := restore(inner, s, r, path+"["+strconv.Itoa(i)+"]")
			if err != nil {
				return nil, err
			}
			out[i] = got
		}
		return out, nil
	}
	return given, nil
}
