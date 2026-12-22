package authorisation

import (
	"errors"
	"testing"
	"time"

	"identity-agent-core/schemas"
)

const reposBody = `{"repositories":[{"repository":"acme/docs","access":"write"},{"repository":"Acme/Site","access":"read"}]}`

// repoGrant is an AI agent grant issued now, giving these capabilities and
// limits, on a request.
func (w *world) repoGrant(req map[string]interface{}, about string, caps []string, limits map[string]interface{}) []byte {
	attrs := map[string]interface{}{"asset_type": "ai_agent", "name": "Research assistant", "capabilities": caps,
		"request": req, "about": about}
	if len(limits) > 0 {
		attrs["resource_constraints"] = limits
	}
	acdc, _ := w.build(schemas.AIAgentGrant.Schema.SAID, agentAID, time.Now().UTC(), attrs, w.edge())
	return acdc
}

func repoLimit(pairs ...string) map[string]interface{} {
	var names, ids []interface{}
	for i := 0; i < len(pairs); i += 2 {
		names, ids = append(names, pairs[i]), append(ids, pairs[i+1])
	}
	return map[string]interface{}{"repository": names, "repository_id": ids}
}

// What a request for repositories asked holds: write on docs, and read on
// both, whatever else the AI agent may do.
func TestARequestForRepositoriesThatHoldsPasses(t *testing.T) {
	w := newWorld(t)
	req := w.signs("PUT", "/api/mcp/agents/agent-1/github", reposBody, ago(time.Minute))
	cred := w.repoGrant(req, "agent-1", []string{"agent.message.send", "code.repository.read", "code.repository.write"},
		map[string]interface{}{
			"code.repository.read":  repoLimit("acme/docs", "101", "acme/site", "103"),
			"code.repository.write": repoLimit("acme/docs", "101"),
		})
	if err := w.check(cred); err != nil {
		t.Fatalf("a request for repositories that holds was refused: %v", err)
	}
	none := w.signs("PUT", "/api/mcp/agents/agent-1/github", `{"repositories":[]}`, ago(time.Minute))
	if err := w.check(w.repoGrant(none, "agent-1", []string{"agent.message.send"}, nil)); err != nil {
		t.Fatalf("a request for no repositories that holds was refused: %v", err)
	}
}

// A grant that gives other repositories, other access, or another AI agent
// than the request asked for does not rest on it.
func TestARepositoryGrantMustBeWhatWasAskedFor(t *testing.T) {
	w := newWorld(t)
	read := repoLimit("acme/docs", "101", "acme/site", "103")
	write := repoLimit("acme/docs", "101")
	both := []string{"code.repository.read", "code.repository.write"}
	cases := map[string][]byte{
		"a repository not asked for": w.repoGrant(w.signs("PUT", "/api/mcp/agents/agent-1/github", reposBody, ago(time.Minute)), "agent-1", both,
			map[string]interface{}{"code.repository.read": repoLimit("acme/docs", "101", "acme/site", "103", "acme/secret", "104"), "code.repository.write": write}),
		"write where only read was asked": w.repoGrant(w.signs("PUT", "/api/mcp/agents/agent-1/github", reposBody, ago(time.Minute)), "agent-1", both,
			map[string]interface{}{"code.repository.read": read, "code.repository.write": repoLimit("acme/docs", "101", "acme/site", "103")}),
		"a repository asked for left out": w.repoGrant(w.signs("PUT", "/api/mcp/agents/agent-1/github", reposBody, ago(time.Minute)), "agent-1",
			[]string{"code.repository.read"}, map[string]interface{}{"code.repository.read": read}),
		"a repository without its number": w.repoGrant(w.signs("PUT", "/api/mcp/agents/agent-1/github", reposBody, ago(time.Minute)), "agent-1", both,
			map[string]interface{}{"code.repository.read": map[string]interface{}{"repository": []interface{}{"acme/docs", "acme/site"}, "repository_id": []interface{}{"101"}}, "code.repository.write": write}),
		"one number for two repositories": w.repoGrant(w.signs("PUT", "/api/mcp/agents/agent-1/github", reposBody, ago(time.Minute)), "agent-1", both,
			map[string]interface{}{"code.repository.read": repoLimit("acme/docs", "101", "acme/site", "101"), "code.repository.write": write}),
		"another AI agent": w.repoGrant(w.signs("PUT", "/api/mcp/agents/agent-1/github", reposBody, ago(time.Minute)), "agent-2", both,
			map[string]interface{}{"code.repository.read": read, "code.repository.write": write}),
		"repositories when none were asked": w.repoGrant(w.signs("PUT", "/api/mcp/agents/agent-1/github", `{"repositories":[]}`, ago(time.Minute)), "agent-1",
			[]string{"code.repository.read"}, map[string]interface{}{"code.repository.read": read}),
	}
	// Whatever else a client puts beside a repository is not kept.
	if asked, _ := Asked(`{"repositories":[{"repository":"acme/docs","access":"read","note":"private"}]}`); string(asked["repositories"]) != `[{"repository":"acme/docs","access":"read"}]` {
		t.Errorf("a request's repositories are kept with more than was asked: %s", asked["repositories"])
	}
	for name, cred := range cases {
		// Each was built on the body it was signed over; check against that one.
		if name == "repositories when none were asked" {
			w.body = `{"repositories":[]}`
		} else {
			w.body = reposBody
		}
		if err := w.check(cred); err == nil {
			t.Errorf("a grant giving %s was accepted", name)
		}
	}
}

// A grant's limits carry entries that are not lists, such as how many
// conversations its AI agent may open in an hour. A request for repositories
// reads only the repository entries, so a grant that also carries such a
// number still rests on it; a repository entry that is not a list does not.
func TestARepositoryGrantMayCarryANumericLimit(t *testing.T) {
	w := newWorld(t)
	caps := []string{"agent.message.send", "code.repository.read", "code.repository.write"}
	open := map[string]interface{}{"per_hour": 6}
	grant := func(read, write interface{}) []byte {
		return w.repoGrant(w.signs("PUT", "/api/mcp/agents/agent-1/github", reposBody, ago(time.Minute)), "agent-1", caps,
			map[string]interface{}{
				"agent.message.send":    map[string]interface{}{"to": []interface{}{"agent-2"}},
				"agent.message.open":    open,
				"code.repository.read":  read,
				"code.repository.write": write,
			})
	}
	w.body = reposBody
	if err := w.check(grant(repoLimit("acme/docs", "101", "acme/site", "103"), repoLimit("acme/docs", "101"))); err != nil {
		t.Fatalf("a grant carrying a count of openings per hour beside its repositories was refused: %v", err)
	}
	for name, cred := range map[string][]byte{
		"a repository not asked for": grant(repoLimit("acme/docs", "101", "acme/site", "103", "acme/secret", "104"), repoLimit("acme/docs", "101")),
		"repositories given as text": grant(map[string]interface{}{"repository": "acme/docs", "repository_id": []interface{}{"101"}}, repoLimit("acme/docs", "101")),
		"numbers given as a number":  grant(repoLimit("acme/docs", "101", "acme/site", "103"), map[string]interface{}{"repository": []interface{}{"acme/docs"}, "repository_id": 101}),
		"a limit that is a list":     grant([]interface{}{"acme/docs", "acme/site"}, repoLimit("acme/docs", "101")),
	} {
		err := w.check(cred)
		if err == nil {
			t.Errorf("a grant giving %s beside a count of openings was accepted", name)
			continue
		}
		// Only a grant that reads, and gives other than was asked, is
		// ErrNotAsked; one the issuer built unreadably is its own fault.
		if want := name == "a repository not asked for"; errors.Is(err, ErrNotAsked) != want {
			t.Errorf("a grant giving %s was refused as %v; ErrNotAsked should be %v", name, err, want)
		}
	}
}

// Limits read for repositories: only the two GitHub entries, and limits that
// are not an object at all are refused.
func TestRepositoryLimitsReadOnlyTheRepositoryEntries(t *testing.T) {
	got, err := repositoryLimits([]byte(`{"agent.message.open":{"per_hour":6},"agent.create":{"max_total":["3"]},"code.repository.read":{"repository":["acme/docs"],"repository_id":["101"],"note":7}}`))
	if err != nil {
		t.Fatalf("limits with a number beside the repositories were refused: %v", err)
	}
	if len(got) != 1 || len(got["code.repository.read"]["repository"]) != 1 || len(got["code.repository.read"]["repository_id"]) != 1 {
		t.Errorf("read %v, want only the read entry's repository and its number", got)
	}
	for _, bad := range []string{`"limits"`, `[1]`, `{"code.repository.write":"acme/docs"}`, `{"code.repository.read":null}`, `{"code.repository.read":{"repository":[1]}}`} {
		if _, err := repositoryLimits([]byte(bad)); err == nil {
			t.Errorf("limits %s were read", bad)
		}
	}
}

// ErrNotAsked is said only of a request whose body is the one signed: a grant
// that gives other than was asked, checked against another body, is refused
// for the body.
func TestErrNotAskedIsOnlyForTheBodySigned(t *testing.T) {
	w := newWorld(t)
	cred := w.repoGrant(w.signs("PUT", "/api/mcp/agents/agent-1/github", reposBody, ago(time.Minute)), "agent-1",
		[]string{"code.repository.read"}, map[string]interface{}{"code.repository.read": repoLimit("acme/secret", "104")})
	w.body = reposBody
	if err := w.check(cred); !errors.Is(err, ErrNotAsked) {
		t.Fatalf("a grant giving a repository not asked for was refused as %v, not ErrNotAsked", err)
	}
	w.body = `{"repositories":[{"repository":"acme/secret","access":"read"}]}`
	if err := w.check(cred); err == nil || errors.Is(err, ErrNotAsked) {
		t.Errorf("checked against another body, the grant was refused as %v", err)
	}
}

// A repository grant that gives one not asked for stays refused when the body
// is withheld.
func TestARepositoryRefusalStandsWhenTheBodyIsWithheld(t *testing.T) {
	w := newWorld(t)
	cred := w.repoGrant(w.signs("PUT", "/api/mcp/agents/agent-1/github", reposBody, ago(time.Minute)), "agent-1",
		[]string{"code.repository.read"}, map[string]interface{}{"code.repository.read": repoLimit("acme/secret", "104")})
	if err := Check(Input{Credential: cred, Grant: w.grant, GrantLog: w.log}); errors.Is(err, ErrBodyWithheld) || !errors.Is(err, ErrNotAsked) {
		t.Errorf("a grant giving a repository not asked for, body withheld, was refused as %v", err)
	}
}
