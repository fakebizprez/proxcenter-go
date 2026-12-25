package k8sobjects

import (
	"context"
	"errors"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// Member is someone who has only projects of a cluster, for other ways to make
// objects than YAML, such as a chart.
type Member struct {
	Client *k8s.Client // acts as the member
	member *member
}

// MemberOf returns the caller as a member. scope is where they hold k8s.manage.
func MemberOf(c *api.Call, cl *k8s.Cluster, scope k8s.Scope) (*Member, error) {
	m, client, err := memberOf(c, cl, scope)
	if err != nil {
		return nil, err
	}
	return &Member{client, m}, nil
}

// User is who the member is in the cluster.
func (m *Member) User() string { return m.member.as }

// Writes reports whether the member may change things in a namespace.
func (m *Member) Writes(namespace string) bool { return m.member.writes[namespace] }

// Check returns why the member may not make some objects, or nil. namespace is
// where those go that name none.
func (m *Member) Check(ctx context.Context, docs []any, namespace string) error {
	var objects []k8s.Object
	for _, d := range docs {
		if o, ok := d.(k8s.Object); ok && len(o) > 0 {
			objects = append(objects, o)
		} else if d != nil {
			return errors.New("not_an_object")
		}
	}
	err := m.member.check(ctx, &k8s.Kinds{Client: m.Client}, objects, namespace)
	var refused *refusal
	if errors.As(err, &refused) {
		return errors.New(refused.code + ": " + refused.message)
	}
	return err
}
