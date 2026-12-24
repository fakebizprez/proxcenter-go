package k8s

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"go.yaml.in/yaml/v3"
)

// YAML is read and written as the yaml package of Node does it with its
// defaults, so that people see the same text and a value like "yes" stays a
// text.

const (
	maxYAMLDepth = 200
	maxYAMLNodes = 200_000 // aliases counted each time they are used
)

// ErrTag is the refusal of a value that is not a map, a list or a plain value.
var ErrTag = errors.New("only maps, lists and plain values are applied (no !!set, !!omap, !!binary or !!timestamp tag)")

// ParseYAML reads every document of a text. Numbers are json.Number.
func ParseYAML(text string) ([]any, error) {
	d := yaml.NewDecoder(strings.NewReader(text))
	var out []any
	r := yamlReader{left: maxYAMLNodes}
	for {
		var n yaml.Node
		err := d.Decode(&n)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		v, err := r.value(&n, 0)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
}

type yamlReader struct{ left int }

func (r *yamlReader) value(n *yaml.Node, depth int) (any, error) {
	if r.left--; r.left < 0 || depth > maxYAMLDepth {
		return nil, errors.New("the YAML is too deep or repeats too much")
	}
	switch n.Kind {
	case yaml.DocumentNode:
		return r.value(n.Content[0], depth)
	case yaml.AliasNode:
		return r.value(n.Alias, depth+1)
	case yaml.SequenceNode:
		if tag := n.ShortTag(); tag != "!!seq" && strings.HasPrefix(tag, "!!") {
			return nil, ErrTag
		}
		out := make([]any, len(n.Content))
		for i, item := range n.Content {
			var err error
			if out[i], err = r.value(item, depth+1); err != nil {
				return nil, err
			}
		}
		return out, nil
	case yaml.MappingNode:
		if tag := n.ShortTag(); tag != "!!map" && strings.HasPrefix(tag, "!!") {
			return nil, ErrTag
		}
		out := make(Object, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, err := r.value(n.Content[i], depth+1)
			if err != nil {
				return nil, err
			}
			key := fmt.Sprint(k)
			switch k.(type) {
			case nil:
				key = ""
			case Object, []any:
				return nil, errors.New("a key must be a plain value")
			}
			if _, twice := out[key]; twice {
				return nil, fmt.Errorf("line %d: Map keys must be unique", n.Content[i].Line)
			}
			if out[key], err = r.value(n.Content[i+1], depth+1); err != nil {
				return nil, err
			}
		}
		return out, nil
	case yaml.ScalarNode:
		return yamlScalar(n)
	}
	return nil, nil
}

var (
	yamlNull  = regexp.MustCompile(`^(?:~|[Nn]ull|NULL)?$`)
	yamlBool  = regexp.MustCompile(`^(?:[Tt]rue|TRUE|[Ff]alse|FALSE)$`)
	yamlOct   = regexp.MustCompile(`^0o[0-7]+$`)
	yamlHex   = regexp.MustCompile(`^0x[0-9a-fA-F]+$`)
	yamlInt   = regexp.MustCompile(`^[-+]?[0-9]+$`)
	yamlFloat = regexp.MustCompile(`^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)([eE][-+]?[0-9]+)?$`)
	yamlOdd   = regexp.MustCompile(`^(?:[-+]?\.(?:inf|Inf|INF)|\.nan|\.NaN|\.NAN)$`)
)

func yamlScalar(n *yaml.Node) (any, error) {
	quoted := n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0
	if n.Style&yaml.TaggedStyle != 0 {
		switch n.ShortTag() {
		case "!!str":
			return n.Value, nil
		case "!!int", "!!float", "!!bool", "!!null":
			quoted = false
		default:
			if strings.HasPrefix(n.ShortTag(), "!!") {
				return nil, ErrTag
			}
			return n.Value, nil
		}
	}
	s := n.Value
	switch {
	case quoted:
		return s, nil
	case yamlNull.MatchString(s):
		return nil, nil
	case yamlBool.MatchString(s):
		return s[0] == 't' || s[0] == 'T', nil
	case yamlOct.MatchString(s), yamlHex.MatchString(s):
		i, err := strconv.ParseUint(s, 0, 64)
		if err != nil {
			return nil, err
		}
		return json.Number(strconv.FormatUint(i, 10)), nil
	case yamlInt.MatchString(s):
		negative := strings.HasPrefix(s, "-")
		digits := strings.TrimLeft(strings.TrimLeft(s, "+-"), "0")
		if digits == "" {
			return json.Number("0"), nil
		}
		if negative {
			digits = "-" + digits
		}
		return json.Number(digits), nil
	case yamlFloat.MatchString(s):
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return nil, err
		}
		return json.Number(jsFloat(f)), nil
	case yamlOdd.MatchString(s):
		return nil, errors.New("a number must be finite")
	}
	return s, nil
}

// jsFloat writes a number as JavaScript does.
func jsFloat(f float64) string {
	if f == 0 {
		return "0"
	}
	if a := math.Abs(f); a >= 1e21 || a < 1e-6 {
		s := strconv.FormatFloat(f, 'e', -1, 64)
		mantissa, exponent, _ := strings.Cut(s, "e")
		return mantissa + "e" + exponent[:1] + strings.TrimLeft(exponent[1:], "0")
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

// jsNumber writes a JSON number as JavaScript does after reading it, except
// that a large whole number keeps all its digits.
func jsNumber(n json.Number) string {
	if yamlInt.MatchString(n.String()) {
		return n.String()
	}
	f, err := n.Float64()
	if err != nil {
		return n.String()
	}
	return jsFloat(f)
}

// Pairs is an object whose keys stay in the order they are written.
type Pairs []Pair

// Pair is one key of Pairs.
type Pair struct {
	Key   string
	Value any
}

// YAML writes a value. Lines are folded at width, or never when it is 0. The
// keys of an Object are sorted, as kubectl shows them.
func YAML(v any, width int) string {
	w := yamlWriter{width: width}
	return w.value(v, "", -1) + "\n"
}

// HelmYAML writes values so that Helm reads them the same. It reads the older
// YAML 1.1, where a plain yes is no text.
func HelmYAML(v any) string {
	w := yamlWriter{old: true}
	return w.value(v, "", -1) + "\n"
}

type yamlWriter struct {
	width int
	old   bool // write for YAML 1.1
}

// yamlOld is what YAML 1.1 takes for something other than a text, besides what
// YAML 1.2 does.
var yamlOld = regexp.MustCompile(`^(?:[YyNn]|[Yy]es|YES|[Nn]o|NO|[Oo]n|ON|[Oo]ff|OFF|[-+]?0b[01_]+|[-+]?0x[0-9a-fA-F_]+|[-+]?[0-9][0-9_]*|[-+]?(?:[0-9][0-9_]*)?\.[0-9_]*|[-+]?(?:[0-9][0-9_]*)?(?:\.[0-9_]*)?[eE][-+]?[0-9]+)$`)

// value writes a value whose further lines start with indent. at is how far the
// first line already is, or -1.
func (w yamlWriter) value(v any, indent string, at int) string {
	if pairs, ok := yamlPairs(v); ok {
		if len(pairs) == 0 {
			return "{}"
		}
		lines := make([]string, len(pairs))
		for i, p := range pairs {
			lines[i] = w.pair(p, indent)
		}
		return strings.Join(lines, "\n"+indent)
	}
	switch v := v.(type) {
	case []any:
		if len(v) == 0 {
			return "[]"
		}
		lines := make([]string, len(v))
		for i, item := range v {
			lines[i] = "- " + w.value(item, indent+"  ", -1)
		}
		return strings.Join(lines, "\n"+indent)
	case []string:
		return w.value(anySlice(v), indent, at)
	case []Object:
		return w.value(anySlice(v), indent, at)
	case string:
		return w.text(v, indent, at, false)
	case json.Number:
		return jsNumber(v)
	case nil:
		return "null"
	case float64:
		return jsFloat(v)
	}
	return fmt.Sprint(v) // a bool or a whole number
}

func anySlice[T any](in []T) []any {
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = v
	}
	return out
}

func yamlPairs(v any) (Pairs, bool) {
	switch v := v.(type) {
	case Pairs:
		return v, true
	case Object:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		out := make(Pairs, len(keys))
		for i, k := range keys {
			out[i] = Pair{k, v[k]}
		}
		return out, true
	case map[string]string:
		o := make(Object, len(v))
		for k, text := range v {
			o[k] = text
		}
		return yamlPairs(o)
	}
	return nil, false
}

func (w yamlWriter) pair(p Pair, indent string) string {
	key := w.text(p.Key, indent+"  ", -1, true)
	inner := indent + "  "
	if len(jsUnits(key)) > 1024 {
		return "? " + key + "\n" + indent + ": " + w.value(p.Value, inner, -1)
	}
	key += ":"
	var many bool
	if pairs, ok := yamlPairs(p.Value); ok {
		many = len(pairs) > 0
	}
	switch v := p.Value.(type) {
	case []any:
		many = len(v) > 0
	case []string:
		many = len(v) > 0
	case []Object:
		many = len(v) > 0
	}
	if many {
		return key + "\n" + inner + w.value(p.Value, inner, -1)
	}
	return key + " " + w.value(p.Value, inner, len(jsUnits(key))+1)
}

var (
	yamlControl  = regexp.MustCompile(`[\x00-\x08\x0b-\x1f\x{7f}-\x{9f}]`)
	yamlNotPlain = regexp.MustCompile(`^[\n\t ,\[\]{}#&*!|>'"%@` + "`" + `]|^[?-]$|^[?-][ \t]|[\n:][ \t]|[ \t]\n|[\n\t ]#|[\n\t :]$`)
	yamlMarker   = regexp.MustCompile(`(?m)^(%|---|\.\.\.)`)
	yamlSpaced   = regexp.MustCompile(`[ \t]\n|\n[ \t]`)
	yamlEndSpace = regexp.MustCompile(`\n[\t ]+$`)
	newlines     = regexp.MustCompile(`\n+`)
)

// text writes a string in the plainest form that reads back as the same string.
func (w yamlWriter) text(s, indent string, at int, key bool) string {
	switch {
	case yamlControl.MatchString(s):
		return w.double(s, indent, at, key)
	case key && strings.Contains(s, "\n"):
		return w.quoted(s, indent, at, key)
	case yamlNotPlain.MatchString(s):
		if key || !strings.Contains(s, "\n") {
			return w.quoted(s, indent, at, key)
		}
		return w.block(s, indent, at)
	case !key && strings.Contains(s, "\n"):
		return w.block(s, indent, at)
	case w.old && yamlOld.MatchString(s), key && indent == "  " && yamlMarker.MatchString(s),
		yamlNull.MatchString(s), yamlBool.MatchString(s), !w.old && yamlOct.MatchString(s), yamlHex.MatchString(s), yamlInt.MatchString(s), yamlFloat.MatchString(s), yamlOdd.MatchString(s):
		return w.quoted(s, indent, at, key)
	case key:
		return s
	}
	return w.fold(s, indent, foldFlow, at, nil)
}

func (w yamlWriter) quoted(s, indent string, at int, key bool) string {
	if strings.Contains(s, `"`) && !strings.Contains(s, `'`) {
		return w.single(s, indent, at, key)
	}
	return w.double(s, indent, at, key)
}

func (w yamlWriter) single(s, indent string, at int, key bool) string {
	if key && strings.Contains(s, "\n") || yamlSpaced.MatchString(s) {
		return w.double(s, indent, at, key)
	}
	out := "'" + newlines.ReplaceAllString(strings.ReplaceAll(s, "'", "''"), "${0}\n"+indent) + "'"
	if key {
		return out
	}
	return w.fold(out, indent, foldFlow, at, nil)
}

// yamlEscapes are the short forms of what JSON writes as \u00XX.
var yamlEscapes = map[string]string{"0000": `\0`, "0007": `\a`, "000b": `\v`, "001b": `\e`}

func (w yamlWriter) double(s, indent string, at int, key bool) string {
	text := jsQuote(s)
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		if strings.HasPrefix(text[i:], ` \n`) {
			// A space before a line break would be folded away.
			b.WriteString(`\ `)
			i++
		}
		if text[i] != '\\' {
			b.WriteByte(text[i])
			continue
		}
		switch text[i+1] {
		case 'u':
			code := text[i+2 : i+6]
			switch short := yamlEscapes[code]; {
			case short != "":
				b.WriteString(short)
			case strings.HasPrefix(code, "00"):
				b.WriteString(`\x` + code[2:])
			default:
				b.WriteString(text[i : i+6])
			}
			i += 5
		case 'n':
			if key || text[i+2] == '"' || len(jsUnits(text)) < 40 {
				b.WriteString(`\n`)
				i++
				continue
			}
			b.WriteString("\n\n")
			for i+4 < len(text) && text[i+2] == '\\' && text[i+3] == 'n' && text[i+4] != '"' {
				b.WriteByte('\n')
				i += 2
			}
			b.WriteString(indent)
			if text[i+2] == ' ' {
				b.WriteByte('\\')
			}
			i++
		default:
			b.WriteString(text[i : i+2])
			i++
		}
	}
	if key {
		return b.String()
	}
	return w.fold(b.String(), indent, foldQuoted, at, nil)
}

// jsQuote writes a string as JSON.stringify does.
func jsQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r < 0x20:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// block writes a string of several lines after a | or a >.
func (w yamlWriter) block(s, indent string, at int) string {
	if yamlEndSpace.MatchString(s) {
		return w.quoted(s, indent, at, false)
	}
	if indent == "" && yamlMarker.MatchString(s) {
		indent = "  "
	}
	literal := !w.tooLong(s, len(indent))
	body := strings.TrimRight(s, "\n\t ")
	end := s[len(body):]
	chomp := ""
	switch at := strings.IndexByte(end, '\n'); {
	case at < 0:
		chomp = "-"
	case s == end || at != len(end)-1:
		chomp = "+"
	}
	if end != "" {
		end = strings.TrimSuffix(end, "\n")
		end = indentRuns(end, indent)
	}
	lead := len(body) - len(strings.TrimLeft(body, " \n"))
	spaced := strings.Contains(body[:lead], " ")
	start := body[:strings.LastIndexByte(body[:lead], '\n')+1]
	if !strings.Contains(body[:lead], "\n") {
		start = body[:lead]
	}
	body = body[len(start):]
	start = newlines.ReplaceAllString(start, "${0}"+indent)
	header := chomp
	if spaced {
		header = map[bool]string{true: "2", false: "1"}[indent != ""] + chomp
	}
	if !literal {
		folded := newlines.ReplaceAllString(moreIndented(newlines.ReplaceAllString(body, "\n${0}")), "${0}"+indent)
		overflow := false
		if text := w.fold(start+folded+end, indent, foldBlock, len(indent), &overflow); !overflow {
			return ">" + header + "\n" + indent + text
		}
	}
	return "|" + header + "\n" + indent + start + newlines.ReplaceAllString(body, "${0}"+indent) + end
}

func (w yamlWriter) tooLong(s string, indent int) bool {
	if w.width <= 0 {
		return false
	}
	for line := range strings.SplitSeq(s, "\n") {
		if len(jsUnits(line)) > w.width-indent {
			return true
		}
	}
	return false
}

// indentRuns indents after each run of line breaks, but not at the end.
func indentRuns(s, indent string) string {
	body := strings.TrimRight(s, "\n")
	return newlines.ReplaceAllString(body, "${0}"+indent) + s[len(body):]
}

// moreIndented takes back the line breaks that folding adds around lines that
// start with a space, which are never folded.
func moreIndented(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		line := i
		if s[i] == '\n' {
			line++
		}
		if i > 0 && line == i || line == len(s) || s[line] != ' ' && s[line] != '\t' {
			b.WriteByte(s[i])
			i++
			continue
		}
		end := line + strings.IndexByte(s[line:]+"\n", '\n')
		next := end + len(s[end:]) - len(strings.TrimLeft(s[end:], "\n\t "))
		b.WriteString(s[line:end])
		i = end
		if next > end && s[next-1] == '\n' {
			b.WriteString(s[end : next-1])
			i = next
		}
	}
	return b.String()
}

func jsUnits(s string) []uint16 { return utf16.Encode([]rune(s)) }

type foldMode int

const (
	foldFlow foldMode = iota
	foldBlock
	foldQuoted
)

// fold breaks a text at its spaces where a line gets too long. overflow, when
// not nil, reports that a line could not be broken.
func (w yamlWriter) fold(s, indent string, mode foldMode, at int, overflow *bool) string {
	const narrow = 20
	text := jsUnits(s)
	step := max(1+narrow, 1+w.width-len(indent))
	if w.width <= 0 || len(text) <= step {
		return s
	}
	char := func(i int) rune {
		if i < 0 || i >= len(text) {
			return 0
		}
		return rune(text[i])
	}
	var folds []int
	escaped := map[int]bool{}
	end := w.width - len(indent)
	if at >= 0 {
		if at > w.width-narrow {
			folds = append(folds, 0)
		} else {
			end = w.width - at
		}
	}
	split, prev := -1, rune(0)
	i, escStart, escEnd := -1, -1, -1
	skip := func() {
		// Lines that start with a space are left as they are.
		stop, start, ch := i, i+1, char(i+1)
		for ch == ' ' || ch == '\t' {
			if i < start+len(indent) {
				i++
				ch = char(i)
				continue
			}
			for {
				i++
				ch = char(i)
				if i >= len(text) || ch == '\n' {
					break
				}
			}
			stop, start = i, i+1
			ch = char(start)
		}
		i = stop
	}
	if mode == foldBlock {
		if skip(); i != -1 {
			end = i + step
		}
	}
	over := false
	for i++; i < len(text); i++ {
		ch := char(i)
		if mode == foldQuoted && ch == '\\' {
			escStart = i
			switch char(i + 1) {
			case 'x':
				i += 3
			case 'u':
				i += 5
			case 'U':
				i += 9
			default:
				i++
			}
			escEnd = i
		}
		if ch == '\n' {
			if mode == foldBlock {
				skip()
			}
			end, split = i+len(indent)+step, -1
		} else {
			if next := char(i + 1); ch == ' ' && prev != 0 && prev != ' ' && prev != '\n' && prev != '\t' && next != 0 && next != ' ' && next != '\n' && next != '\t' {
				split = i
			}
			if i >= end {
				switch {
				case split > 0:
					folds = append(folds, split)
					end, split = split+step, -1
				case mode == foldQuoted:
					for prev == ' ' || prev == '\t' {
						prev = ch
						i++
						ch = char(i)
						over = true
					}
					j := escStart - 1
					if i > escEnd+1 {
						j = i - 2
					}
					if escaped[j] {
						return s
					}
					folds = append(folds, j)
					escaped[j] = true
					end, split = j+step, -1
				default:
					over = true
				}
			}
		}
		prev = ch
	}
	if over && overflow != nil {
		*overflow = true
	}
	if len(folds) == 0 {
		return s
	}
	cut := func(from, to int) string { return string(utf16.Decode(text[min(from, to):to])) }
	out := cut(0, folds[0])
	for n, f := range folds {
		stop := len(text)
		if n+1 < len(folds) {
			stop = folds[n+1]
		}
		if f == 0 {
			out = "\n" + indent + cut(0, stop)
			continue
		}
		if mode == foldQuoted && escaped[f] {
			out += string(utf16.Decode(text[f:f+1])) + `\`
		}
		out += "\n" + indent + cut(f+1, stop)
	}
	return out
}
