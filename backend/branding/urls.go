package branding

import (
	"net/url"
	"slices"
	"strings"
)

const uploads = "/api/v1/settings/branding/uploads/"

type pair struct{ key, value string }

// address splits the address of an uploaded file. Any other address, such as
// one on another server, is left alone.
func address(raw string) (path string, query []pair, fragment string, ok bool) {
	raw = local(raw)
	rest, ok := strings.CutPrefix(raw, uploads)
	if !ok {
		return raw, nil, "", false
	}
	rest, fragment, _ = strings.Cut(rest, "#")
	rest, search, _ := strings.Cut(rest, "?")
	path = uploads + rest
	if clean, err := url.Parse(path); err == nil {
		path = (&url.URL{Path: "/"}).ResolveReference(clean).EscapedPath() // without ".." and with odd characters encoded
	}
	for part := range strings.SplitSeq(search, "&") {
		if part == "" {
			continue
		}
		key, value, _ := strings.Cut(part, "=")
		query = append(query, pair{unescape(key), unescape(value)})
	}
	return path, query, fragment, true
}

// local moves the addresses of old versions to where files are served now.
func local(raw string) string {
	if name, old := strings.CutPrefix(raw, "/uploads/branding/"); old {
		return uploads + name
	}
	return raw
}

func join(path string, query []pair, fragment string) string {
	parts := make([]string, len(query))
	for i, p := range query {
		parts[i] = escape(p.key) + "=" + escape(p.value)
	}
	if len(parts) > 0 {
		path += "?" + strings.Join(parts, "&")
	}
	if fragment != "" {
		path += "#" + fragment
	}
	return path
}

// escape encodes text as a browser does in a query.
func escape(s string) string {
	return strings.NewReplacer("%2A", "*", "~", "%7E").Replace(url.QueryEscape(s))
}

// unescape reads text in a query. A stray % stands for itself.
func unescape(s string) string {
	s = strings.ReplaceAll(s, "+", " ")
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if c, err := url.PathUnescape(s[i : i+3]); err == nil {
				b.WriteString(c)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return strings.ToValidUTF8(b.String(), "\ufffd")
}

// bare returns the address in the form it is stored in, without who owns the
// file and who reads it.
func bare(raw string) string {
	path, query, fragment, ok := address(raw)
	if !ok {
		return path
	}
	query = slices.DeleteFunc(query, func(p pair) bool { return p.key == "tenant" || p.key == "scope" })
	return join(path, query, fragment)
}

// scoped returns the address for a reader. The reader's tenant is only there to
// make a browser load the picture again after a change of tenant.
func scoped(raw, owner, reader string) string {
	path, query, fragment, ok := address(raw)
	if !ok {
		return path
	}
	return join(path, set(set(query, "tenant", owner), "scope", reader), fragment)
}

func set(query []pair, key, value string) []pair {
	found := false
	query = slices.DeleteFunc(slices.Clone(query), func(p pair) bool {
		again := found && p.key == key
		found = found || p.key == key
		return again
	})
	for i := range query {
		if query[i].key == key {
			query[i].value = value
			return query
		}
	}
	return append(query, pair{key, value})
}
