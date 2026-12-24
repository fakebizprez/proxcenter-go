package server

import "testing"

func TestCheckEnvironment(t *testing.T) {
	for name, tt := range map[string]struct {
		env map[string]string
		ok  bool
	}{
		"nothing set":     {nil, true},
		"HA, no address":  {map[string]string{"HA_ENABLED": "true"}, true},
		"HA":              {map[string]string{"HA_ENABLED": "true", "VIP": "10.0.0.9"}, false},
		"HA, no redirect": {map[string]string{"HA_ENABLED": "true", "VIP": "10.0.0.9", "HA_REDIRECT_DISABLED": "true"}, true},
		"demo":            {map[string]string{"DEMO_MODE": "true"}, false},
	} {
		if err := checkEnvironment(func(k string) string { return tt.env[k] }); (err == nil) != tt.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
