package client

import (
	"net/http/cookiejar"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

func TestKubeProjects(t *testing.T) {
	c, kube, id := withKube(t)
	ctx := t.Context()

	refused(t, c.SaveKubeProject(ctx, id, KubeProject{Name: "Team One"}), "This name cannot be used.")
	refused(t, c.SaveKubeProject(ctx, id, KubeProject{Name: "team", Quota: &KubeQuota{CPU: "much"}}), "The limits are not valid.")
	if err := c.SaveKubeProject(ctx, id, KubeProject{Name: "team", Description: "The web shop", Quota: &KubeQuota{CPU: "4", Memory: "8Gi", Pods: 20}, Isolated: true}); err != nil {
		t.Fatal(err)
	}
	refused(t, c.SaveKubeProject(ctx, id, KubeProject{Name: "team"}), "Something with this name is there already")
	project := func() KubeProject {
		t.Helper()
		all, err := c.KubeProjects(ctx, id)
		if err != nil || len(all.Projects) != 1 || !all.Access.All {
			t.Fatalf("projects: %+v %v", all, err)
		}
		return all.Projects[0]
	}
	p := project()
	if p.Name != "team" || p.Description != "The web shop" || p.Quota == nil || *p.Quota != (KubeQuota{"4", "8Gi", 20}) || !p.Isolated || p.Members == nil || *p.Members != 0 {
		t.Errorf("the project is %+v", p)
	}

	// Namespaces of it.
	if err := c.JoinProject(ctx, id, p.ID, "shop", true); err != nil {
		t.Error(err)
	}
	refused(t, c.JoinProject(ctx, id, p.ID, "kube-system", true), "This namespace belongs to the system")
	if err := c.AddSpace(ctx, id, NewSpace{Name: "shop-test", Project: p.ID}); err != nil {
		t.Error(err)
	}
	refused(t, c.AddSpace(ctx, id, NewSpace{Name: "shop-test"}), "there already")
	if p = project(); !slices.Equal(p.Namespaces, []string{"shop", "shop-test"}) {
		t.Errorf("the namespaces are %q", p.Namespaces)
	}
	if !strings.Contains(kube.Object("/api/v1/namespaces/shop-test"), `"proxcenter.io/project":"team"`) || len(kube.Paths("shop/networkpolicies/")) != 1 {
		t.Errorf("the cluster has %s and %q", kube.Object("/api/v1/namespaces/shop-test"), kube.Paths("networkpolicies/"))
	}
	if err := c.SeparateAgain(ctx, id, p.ID); err != nil {
		t.Error(err)
	}
	p.Description, p.Isolated, p.Quota = "", false, nil
	if err := c.SaveKubeProject(ctx, id, p); err != nil {
		t.Error(err)
	}
	if p = project(); p.Isolated || p.Quota != nil || p.Description != "" {
		t.Errorf("after a change: %+v", p)
	}
	refused(t, c.SeparateAgain(ctx, id, p.ID), "does not separate its network")
	if err := c.SetExposure(ctx, id, Exposure{NodePort: true}); err != nil {
		t.Error(err)
	}
	if all, err := c.KubeProjects(ctx, id); err != nil || all.Exposure != (Exposure{NodePort: true}) {
		t.Errorf("exposure: %+v %v", all.Exposure, err)
	}

	// Its members.
	if err := c.AddAccount(ctx, "Grace", "grace@example.test", password); err != nil {
		t.Fatal(err)
	}
	accounts, err := c.Accounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	grace := accounts[slices.IndexFunc(accounts, func(a Account) bool { return a.Name == "Grace" })].ID
	if err := c.GiveRole(ctx, grace, ProjectRoles[1].ID, OneProject, p.ID); err != nil {
		t.Fatal(err)
	}
	members, err := c.ProjectMembers(ctx, p.ID)
	if err != nil || len(members) != 1 || members[0].User.Email != "grace@example.test" || members[0].Role.ID != ProjectRoles[1].ID {
		t.Fatalf("members: %+v %v", members, err)
	}

	// A member sees the project, and no more.
	member := c.again(t, "grace@example.test")
	seen, err := member.KubeProjects(ctx, id)
	if err != nil || seen.Access.All || len(seen.Projects) != 1 || seen.Projects[0].Members != nil {
		t.Errorf("a member sees %+v %v", seen, err)
	}
	refused(t, member.SaveKubeProject(ctx, id, KubeProject{Name: "mine"}), "")
	refused(t, member.DeleteKubeProject(ctx, id, p.ID), "")
	refused(t, member.DeleteSpace(ctx, id, "shop"), "")
	refused(t, member.AddSpace(ctx, id, NewSpace{Name: "more", Project: p.ID}), "")
	if err := c.TakeRole(ctx, members[0].Assignment.ID); err != nil {
		t.Error(err)
	}

	// One namespace.
	s, err := c.KubeSpace(ctx, id, "shop")
	if err != nil || s.Project == nil || s.Project.Name != "team" || s.Contents == nil || s.Contents.Pods != 2 || s.Contents.Volumes != 1 || s.Protected {
		t.Errorf("shop: %+v %v", s, err)
	}
	s.Quota, s.Labels = &KubeQuota{Pods: 5}, map[string]string{"team": "web"}
	if err := c.ChangeSpace(ctx, id, s); err != nil {
		t.Error(err)
	}
	if s, err = c.KubeSpace(ctx, id, "shop"); err != nil || s.Quota == nil || s.Quota.Pods != 5 || s.Labels["team"] != "web" || s.Project == nil {
		t.Errorf("shop after: %+v %v", s, err)
	}
	s.Level = "privileged"
	refused(t, c.ChangeSpace(ctx, id, s), "level of safety")
	refused(t, c.DeleteSpace(ctx, id, "kube-system"), "This namespace belongs to the system")
	if err := c.DeleteSpace(ctx, id, "shop-test"); err != nil || kube.Object("/api/v1/namespaces/shop-test") != "" {
		t.Errorf("deleted: %v", err)
	}
	if err := c.JoinProject(ctx, id, p.ID, "shop", false); err != nil {
		t.Error(err)
	}
	if err := c.DeleteKubeProject(ctx, id, p.ID); err != nil {
		t.Error(err)
	}
	if all, err := c.KubeProjects(ctx, id); err != nil || len(all.Projects) != 0 || kube.Object("/api/v1/namespaces/shop") == "" {
		t.Errorf("after the project: %+v %v", all, err)
	}
}

// again signs in as someone else at the same server.
func (c *Client) again(t *testing.T, email string) *Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	h := *c.http
	h.Jar = jar
	out := &Client{jar: jar, http: &h, known: c.known}
	out.base.Store(c.base.Load())
	out.turn.Store(newTurn())
	if _, err := out.SignIn(t.Context(), email, password, ""); err != nil {
		t.Fatal(err)
	}
	return out
}

// factor gives the user a second factor and returns its secret.
func factor(t *testing.T, c *Client) string {
	t.Helper()
	type answer struct {
		Data struct {
			Secret string `json:"secret"`
			Token  string `json:"enrollToken"`
		} `json:"data"`
	}
	a, err := Send[answer](t.Context(), c, "POST", "/api/v1/auth/2fa/enroll/start", map[string]string{"password": password})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Send[answer](t.Context(), c, "POST", "/api/v1/auth/2fa/enroll/verify", map[string]string{"enrollToken": a.Data.Token, "code": servertest.Code(a.Data.Secret, 0)}); err != nil {
		t.Fatal(err)
	}
	return a.Data.Secret
}

func TestKubectl(t *testing.T) {
	c, kube, id := withKube(t)
	ctx := t.Context()
	accounts, err := c.Accounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	kube.Tokens(accounts[0].ID)

	for _, way := range []string{Direct, Through} {
		k, err := c.Kubectl(ctx, id, way)
		if err != nil || k.Enabled || k.Factor || !k.CanManage || !k.Password || k.Hours != 8 || k.Access != nil || len(k.Accesses) != 0 || k.Grants.Cluster == "" {
			t.Errorf("%s: %+v %v", way, k, err)
		}
		_, err = c.AskKubectl(ctx, id, way, password, "000000")
		refused(t, err, "Access with kubectl is switched off")
		refused(t, c.SetKubectl(ctx, id, way, true, 48, 30), "")
		if err := c.SetKubectl(ctx, id, way, true, 4, 30); err != nil {
			t.Error(err)
		}
		_, err = c.AskKubectl(ctx, id, way, password, "000000")
		refused(t, err, "Set up a second factor")
	}
	secret := factor(t, c)
	for i, way := range []string{Direct, Through} {
		_, err := c.AskKubectl(ctx, id, way, "wrong", servertest.Code(secret, 0))
		refused(t, err, "The password or the code is wrong.")
		config, err := c.AskKubectl(ctx, id, way, password, servertest.Code(secret, int64(i)))
		if err != nil || !strings.Contains(config.Text, "apiVersion: v1") || config.Name != "lab" || config.Ends.IsZero() {
			t.Fatalf("%s: %q %v", way, config.Name, err)
		}
		k, err := c.Kubectl(ctx, id, way)
		if err != nil || k.Access == nil || k.Access.Email != "ada@example.test" || len(k.Accesses) != 1 || k.Hours != 4 {
			t.Errorf("%s: %+v %v", way, k, err)
		}
		if err := c.EndKubectl(ctx, id, way, ""); err != nil {
			t.Error(err)
		}
		refused(t, c.EndKubectl(ctx, id, way, ""), "")
	}
	ended, err := c.KubectlSessions(ctx, id)
	if err != nil || len(ended) != 1 || ended[0].Email != "ada@example.test" || ended[0].Reason == "" {
		t.Errorf("sessions: %+v %v", ended, err)
	}

	limits, people, err := c.KubectlLimits(ctx, id)
	if err != nil || len(limits) != 0 || len(people) != 1 {
		t.Fatalf("limits: %+v %+v %v", limits, people, err)
	}
	if err := c.LimitKubectl(ctx, id, people[0].ID, "none"); err != nil {
		t.Error(err)
	}
	if k, err := c.Kubectl(ctx, id, Direct); err != nil || k.Limit != "none" {
		t.Errorf("limited: %+v %v", k, err)
	}
	if err := c.LimitKubectl(ctx, id, people[0].ID, ""); err != nil {
		t.Error(err)
	}
	if limits, _, err = c.KubectlLimits(ctx, id); err != nil || len(limits) != 0 {
		t.Errorf("limits: %+v %v", limits, err)
	}
	refused(t, c.LimitKubectl(ctx, id, "nobody", "read"), "This user is not there any more.")
}

func TestKubeStores(t *testing.T) {
	c, kube, id := withKube(t)
	ctx := t.Context()
	kube.Set("/api/v1/namespaces/shop/serviceaccounts/default", `{"kind":"ServiceAccount"}`)

	// Registries.
	address, ca := servertest.NewRegistry(t)
	r, err := c.SaveRegistry(ctx, Registry{Name: "ours", Kind: "generic", Address: address, User: servertest.RegistryUser, Insecure: true}, "wrong", ca)
	if err != nil || r.OK == nil || *r.OK || r.Problem != "It refuses the user name or the password." || !r.HasSecret || !r.HasCA {
		t.Fatalf("with a wrong password: %+v %v", r, err)
	}
	if r, err = c.SaveRegistry(ctx, r, servertest.RegistryPassword, ""); err != nil || r.OK == nil || !*r.OK || !r.HasCA {
		t.Fatalf("with the right one: %+v %v", r, err)
	}
	_, err = c.SaveRegistry(ctx, Registry{Name: "ours", Kind: "generic", Address: address}, "", "")
	refused(t, err, "Something with this name is there already.")
	_, err = c.SaveRegistry(ctx, Registry{Name: "x", Kind: "generic", Address: "http://registry.example.test"}, "", "")
	refused(t, err, "It starts with https.")
	moved := r
	moved.Address = "https://elsewhere.example.test"
	_, err = c.SaveRegistry(ctx, moved, "", "")
	refused(t, err, "Enter the password or the token.")
	if r, err = c.CheckRegistry(ctx, r.ID); err != nil || r.OK == nil || !*r.OK {
		t.Errorf("checked: %+v %v", r, err)
	}
	images, err := c.RegistryImages(ctx, r.ID)
	if err != nil || len(images) != 1 || images[0].Name != "shop/web" {
		t.Fatalf("images: %+v %v", images, err)
	}
	if versions, err := c.ImageVersions(ctx, r.ID, images[0]); err != nil || len(versions) != 2 {
		t.Errorf("versions: %+v %v", versions, err)
	}

	// Its login in a namespace.
	pull := PullSecret{Cluster: id, Namespace: "shop", Name: "ours"}
	if err := c.SharePull(ctx, r.ID, pull, "default"); err != nil {
		t.Error(err)
	}
	refused(t, c.SharePull(ctx, r.ID, pull, "nobody"), "")
	all, err := c.PullSecrets(ctx, r.ID)
	if err != nil || len(all) != 1 || all[0].Namespace != "shop" || all[0].ClusterName != "lab" || !all[0].Current {
		t.Fatalf("logins: %+v %v", all, err)
	}
	if err := c.DeletePull(ctx, all[0]); err != nil || kube.Object("/api/v1/namespaces/shop/secrets/ours") != "" {
		t.Error(err)
	}
	refused(t, c.DeletePull(ctx, PullSecret{Cluster: id, Namespace: "shop", Name: "database"}), "")
	if err := c.DeleteRegistry(ctx, r.ID); err != nil {
		t.Error(err)
	}
	refused(t, c.DeleteRegistry(ctx, r.ID), "")

	// Buckets.
	b := BackupTarget{Name: "minio", Endpoint: servertest.NewBucket(t), Bucket: "backups", Key: "wrong", SkipVerify: true}
	refused(t, c.TryTarget(ctx, b, "secret"), "It refuses the user name or the password.")
	b.Key = "right"
	if err := c.TryTarget(ctx, b, "secret"); err != nil {
		t.Error(err)
	}
	refused(t, c.TryTarget(ctx, b, ""), "Enter the secret key.")
	if err := c.SaveTarget(ctx, b, "secret"); err != nil {
		t.Error(err)
	}
	kept, err := c.BackupTargets(ctx)
	if err != nil || len(kept) != 1 || kept[0].Name != "minio" || kept[0].Key != "right" {
		t.Fatalf("targets: %+v %v", kept, err)
	}
	b = kept[0]
	b.Folder = "lab"
	if err := c.SaveTarget(ctx, b, ""); err != nil {
		t.Error(err)
	}
	b.Endpoint = "elsewhere.example.test"
	refused(t, c.SaveTarget(ctx, b, ""), "It is asked again when the address changes.")
	if err := c.DeleteTarget(ctx, b.ID); err != nil {
		t.Error(err)
	}
	refused(t, c.DeleteTarget(ctx, b.ID), "")
}
