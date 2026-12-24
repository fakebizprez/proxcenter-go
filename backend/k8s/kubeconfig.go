package k8s

import (
	"encoding/base64"
	"errors"
	"slices"
	"strings"
)

const maxKubeconfig = 512 << 10

// readKubeconfig reads the text of a kubeconfig. The texts of its errors are
// for people.
func readKubeconfig(text string) (any, error) {
	if text == "" {
		return nil, errors.New("empty")
	}
	if len(text) > maxKubeconfig {
		return nil, errors.New("too large")
	}
	docs, err := ParseYAML(text)
	if err != nil || len(docs) > 1 {
		return nil, errors.New("invalid yaml")
	}
	if len(docs) == 0 {
		return nil, nil
	}
	return docs[0], nil
}

// Contexts returns the names of the contexts in a kubeconfig.
func Contexts(text string) ([]string, error) {
	doc, err := readKubeconfig(text)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, c := range Items(doc, "contexts") {
		if name, ok := At(c, "name").(string); ok {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, errors.New("no contexts")
	}
	return names, nil
}

// Rejected has every reason why a kubeconfig is not taken.
type Rejected []string

func (r Rejected) Error() string { return strings.Join(r, ", ") }

// ReadCredential takes one context out of a kubeconfig. It takes only a token
// or a client certificate given in the text itself: nothing that runs a
// program, reads a file or goes through a proxy. The error is Rejected, or has
// a text for people.
func ReadCredential(text, context string, insecure bool) (Credential, error) {
	doc, err := readKubeconfig(text)
	if err != nil {
		return Credential{}, err
	}
	named := func(list, name, what string) any {
		for _, item := range Items(doc, list) {
			if n, ok := At(item, "name").(string); ok && n == name {
				return At(item, what)
			}
		}
		return nil
	}
	ctx := named("contexts", context, "context")
	if ctx == nil && !slices.ContainsFunc(Items(doc, "contexts"), func(c any) bool { return At(c, "name") == context }) {
		return Credential{}, errors.New("unknown context")
	}
	cluster, _ := named("clusters", Text(ctx, "cluster"), "cluster").(Object)
	user, _ := named("users", Text(ctx, "user"), "user").(Object)
	if cluster == nil || user == nil {
		return Credential{}, errors.New("incomplete context")
	}

	var rejected Rejected
	cred := Credential{Context: context, Server: Text(cluster, "server"), Insecure: True(cluster, "insecure-skip-tls-verify"), ServerName: Text(cluster, "tls-server-name")}
	if !strings.HasPrefix(cred.Server, "https://") {
		rejected = append(rejected, "server must be https")
	}
	if cluster["proxy-url"] != nil && cluster["proxy-url"] != "" {
		rejected = append(rejected, "proxy-url not allowed")
	}
	if cluster["certificate-authority"] != nil && cluster["certificate-authority"] != "" {
		rejected = append(rejected, "CA file reference not allowed (use certificate-authority-data)")
	}
	if cred.Insecure && !insecure {
		rejected = append(rejected, "insecure-skip-tls-verify requires explicit opt-in")
	}
	forbidden := []string{"exec", "auth-provider", "tokenFile", "client-key", "client-certificate", "username", "password", "as", "as-uid", "as-groups", "act-as"}
	for _, k := range forbidden {
		if _, has := user[k]; has {
			rejected = append(rejected, "unsupported auth field: "+k)
		}
	}
	pairs, _ := yamlPairs(user)
	for _, p := range pairs {
		if p.Key != "token" && p.Key != "client-certificate-data" && p.Key != "client-key-data" && !slices.Contains(forbidden, p.Key) {
			rejected = append(rejected, "unknown auth field: "+p.Key)
		}
	}
	token, cert, key := Text(user, "token"), unbase64(user["client-certificate-data"]), unbase64(user["client-key-data"])
	switch {
	case token != "" && cert == "" && key == "":
		cred.Kind, cred.Secret = Token, token
	case token == "" && cert != "" && key != "":
		cred.Kind, cred.Secret = ClientCert, cert+"\n"+key
	case token == "" && cert == "" && key == "":
		rejected = append(rejected, "no supported credential (token or client cert) found")
	default:
		rejected = append(rejected, "ambiguous credential (provide exactly one of token or client cert)")
	}
	if len(rejected) > 0 {
		return Credential{}, rejected
	}
	if !cred.Insecure {
		cred.CA = unbase64(cluster["certificate-authority-data"])
	}
	return cred, nil
}

// unbase64 reads base64 as loosely as Node does: line breaks and missing
// padding are fine.
func unbase64(v any) string {
	s, _ := v.(string)
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '-':
			return '+'
		case r == '_':
			return '/'
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '+', r == '/':
			return r
		}
		return -1
	}, s)
	raw, _ := base64.RawStdEncoding.DecodeString(s)
	return string(raw)
}

// Kubeconfig writes the kubeconfig of a credential, for kubectl.
func (c Credential) Kubeconfig() string {
	name := c.Context
	if name == "" {
		name = "proxcenter"
	}
	base64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	cluster := Pairs{{"server", c.Server}}
	if c.Insecure {
		cluster = append(cluster, Pair{"insecure-skip-tls-verify", true})
	} else if c.CA != "" {
		cluster = append(cluster, Pair{"certificate-authority-data", base64(c.CA)})
	}
	if c.ServerName != "" {
		cluster = append(cluster, Pair{"tls-server-name", c.ServerName})
	}
	user := Pairs{{"token", c.Secret}}
	if c.Kind != Token {
		cert, key := SplitPEM(c.Secret)
		user = Pairs{{"client-certificate-data", base64(cert)}, {"client-key-data", base64(key)}}
	}
	return YAML(Pairs{
		{"apiVersion", "v1"},
		{"kind", "Config"},
		{"clusters", []any{Pairs{{"name", name}, {"cluster", cluster}}}},
		{"users", []any{Pairs{{"name", name + "-user"}, {"user", user}}}},
		{"contexts", []any{Pairs{{"name", name}, {"context", Pairs{{"cluster", name}, {"user", name + "-user"}}}}}},
		{"current-context", name},
	}, 0)
}
