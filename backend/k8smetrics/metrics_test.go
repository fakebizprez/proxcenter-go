package k8smetrics

import (
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

func decode(t *testing.T, text string) []any {
	t.Helper()
	v, err := k8s.Decode([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return v.([]any)
}

func TestAmounts(t *testing.T) {
	for s, want := range map[string]int64{"250m": 250, "2": 2000, "0.5": 500, "1500000n": 1, "2500u": 2, "": 0, "x": 0} {
		if got := millis(s); got != want {
			t.Errorf("millis(%q) = %d, want %d", s, got, want)
		}
	}
	for s, want := range map[string]int64{"1Ki": 1024, "1M": 1e6, "10": 10, "": 0, "x": 0} {
		if got := bytesOf(s); got != want {
			t.Errorf("bytesOf(%q) = %d, want %d", s, got, want)
		}
	}
}

func TestSpan(t *testing.T) {
	now := time.Unix(1_700_000_007, 0)
	for period, want := range map[string]span{
		"1h":  {1_699_996_400, 1_700_000_000, 15, 300},
		"24h": {1_699_913_520, 1_699_999_920, 360, 360},
		"7d":  {1_699_393_920, 1_699_998_720, 2520, 2520},
	} {
		if got := spanOf(period, now); got.end%got.step != 0 || got.step != want.step || got.window != want.window || got.end-got.start != periods[period] || now.Unix()-got.end >= got.step {
			t.Errorf("%s: %+v", period, got)
		}
	}
}

func TestPodPattern(t *testing.T) {
	long := strings.Repeat("a", 70)
	for want, got := range map[string]string{
		"(web-1-|web[.]x-)" + five:     podPattern("deployment", "web", []string{"web-1", "web.x"}, false),
		"":                             podPattern("cronjob", "nightly", nil, false),
		"db-[0-9]+":                    podPattern("statefulset", "db", nil, false),
		strings.Repeat("a", 58) + five: podPattern("daemonset", long, nil, false),
		"import-" + five:               podPattern("job", "import", nil, false),
		"import-[0-9-]*" + five:        podPattern("job", "import", nil, true),
	} {
		if got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}

func TestRestarts(t *testing.T) {
	s := span{start: 100, end: 200}
	got := restartsOf(decode(t, `[
		{"metric":{"pod":"a","container":"c"},"value":[0,"150.9"]}, {"metric":{"pod":"a","container":"c"},"value":[0,"120"]}, {"metric":{"pod":"a","container":"c"},"value":[0,"120"]},
		{"metric":{"pod":"b","container":"c"},"value":[0,"130"]}, {"metric":{"pod":"b","container":"c"},"value":[0,"140"]}, {"metric":{"pod":"b","container":"c"},"value":[0,"900"]},
		{"metric":{"pod":"d","container":"c"},"value":[0,"NaN"]}]`), s)
	if want := []mark{{140, "b", "c"}, {150, "a", "c"}}; !slices.Equal(got, want) {
		t.Error(got)
	}
}

func TestKills(t *testing.T) {
	counted := killsOf(decode(t, `[{"metric":{"pod":"a","container":"c"},"values":[[130,"1"],[115,"1"],[100,"1"],[500,"1"]]}]`), 15)
	if want := []mark{{100, "a", "c"}, {500, "a", "c"}}; !slices.Equal(counted, want) {
		t.Error(counted)
	}
	pod := decode(t, `[{"metadata":{"name":"a"},"status":{"containerStatuses":[
		{"name":"c","lastState":{"terminated":{"reason":"OOMKilled","finishedAt":"1970-01-01T00:08:10Z"}}},
		{"name":"d","lastState":{"terminated":{"reason":"Error","finishedAt":"1970-01-01T00:08:10Z"}}},
		{"name":"e","lastState":{"terminated":{"reason":"OOMKilled","finishedAt":"1970-01-02T00:00:00Z"}}}]}}]`)[0]
	read := lastKills(pod, span{start: 0, end: 1000})
	if want := []mark{{490, "a", "c"}}; !slices.Equal(read, want) {
		t.Error(read)
	}
	if got := kills(counted, read, 300); !slices.Equal(got, []mark{{100, "a", "c"}, {490, "a", "c"}}) {
		t.Error(got)
	}
}

func TestLargest(t *testing.T) {
	var all []line
	for i := range 23 {
		all = append(all, line{string(rune('a' + i)), []point{{1, float64(i)}, {2, math.NaN()}}})
	}
	got := largest(all)
	if len(got) != 21 || got[0].Name != "w" || got[20].Name != "others" || got[20].Points[0] != (point{1, 3}) {
		t.Error(got)
	}
}

func TestPointWithoutNumber(t *testing.T) {
	raw, err := linesOf(decode(t, `[{"values":[[1,"+Inf"],[2,"0.5"]]}]`), "pod")[0].Points[0].MarshalJSON()
	if err != nil || string(raw) != "[1,null]" {
		t.Errorf("%s, %v", raw, err)
	}
}

func TestTokenStaysWithItsServer(t *testing.T) {
	with := func(url, ca string, insecure bool) *setting {
		return &setting{Mode: external, URL: &url, CA: nullable(ca), Insecure: insecure}
	}
	before := with("https://prom.example.test/a", "x", false)
	before.token, before.sealed = "t", new("sealed")
	for name, c := range map[string]struct {
		next *setting
		want bool
	}{
		"the same":               {with("https://PROM.example.test:443/b", "x", false), true},
		"another host":           {with("https://other.example.test/a", "x", false), false},
		"another port":           {with("https://prom.example.test:444/a", "x", false), false},
		"another authority":      {with("https://prom.example.test/a", "y", false), false},
		"no check of who it is":  {with("https://prom.example.test/a", "x", true), false},
		"a Service":              {&setting{Mode: service}, false},
		"one that forgets it":    {&setting{Mode: external, URL: before.URL, CA: before.CA, forget: true}, false},
		"without any before it?": {with("https://prom.example.test/a", "", false), false},
	} {
		c.next.keepToken(before)
		if got := c.next.token == "t"; got != c.want || got != (c.next.sealed != nil) {
			t.Errorf("%s: %v", name, got)
		}
	}
	next := with("https://prom.example.test/a", "x", false)
	next.token, next.sealed = "new", new("other")
	if next.keepToken(before); next.token != "new" || *next.sealed != "other" {
		t.Error("a new token is not used")
	}
	next.keepToken(nil)
}

func TestMatchers(t *testing.T) {
	for text, want := range map[string]bool{`a="b"`: true, `a=~"b|c",d!="\"}"`: true, `a="b"} or up{x="1"`: false, `a="b",`: false, `a=b`: false} {
		_, err := parse(k8s.Object{"mode": "auto", "matchers": text})
		if (err == nil) != want {
			t.Errorf("%s: %v", text, err)
		}
	}
}

func TestRequested(t *testing.T) {
	got := requested(decode(t, `[{"name":"a","resources":{"requests":{"cpu":"100m","memory":"1Ki"}}},{"name":"b","resources":{"requests":{"cpu":"0.2"}}},{"name":"c"}]`), 3)
	if *got.CPU != 0.9 || *got.Memory != 3072 {
		t.Errorf("%v %v", *got.CPU, *got.Memory)
	}
	if got := requested(nil, 3); !reflect.DeepEqual(got, amounts{}) {
		t.Error(got)
	}
}
