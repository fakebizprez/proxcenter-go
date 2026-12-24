package issues

import (
	"encoding/json"
	"strings"
	"testing"
)

// The expected answers come from zod 4.6.7.
func TestCheck(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`{"name": "ab", "list": [1], "n": 2}`, ""},
		{`5`, "[]: Invalid input: expected object, received number"},
		{`{"name": "", "list": [1, 2, 3], "n": 1.5}`, `["name"]: Too small: expected string to have >=1 characters; ["list"]: Too big: expected array to have <=2 items`},
		{`{"name": "abcdef", "list": {}, "n": -1}`, `["name"]: Too big: expected string to have <=5 characters; ["list"]: Invalid input: expected array, received object; ["n"]: Too small: expected number to be >=0`},
		{`{"name": [], "list": [true], "n": 1e9}`, `["name"]: Invalid input: expected string, received array; ["name"]: Too small: expected array to have >=1 items; ["list",0]: Invalid input: expected number, received boolean; ["n"]: Too big: expected number to be <=1000000`},
		{`{}`, `["name"]: Invalid input: expected string, received undefined; ["list"]: Invalid input: expected array, received undefined; ["n"]: Invalid input: expected number, received undefined`},
	} {
		var body any
		if err := json.Unmarshal([]byte(tc.body), &body); err != nil {
			t.Fatal(err)
		}
		v, list := Check(body)
		if v.Object() {
			v.Key("name").Text(1, 5)
			v.Key("list").Array(2, func(v Value) { v.Number(0, 10) })
			v.Key("n").Number(0, 1e6)
		}
		var got []string
		for _, i := range *list {
			path, _ := json.Marshal(i["path"])
			got = append(got, string(path)+": "+i["message"].(string))
		}
		if s := strings.Join(got, "; "); s != tc.want {
			t.Errorf("%s:\ngot  %s\nwant %s", tc.body, s, tc.want)
		}
	}
}
