package server

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/url"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/endpoint"
	"identity-agent-core/store"
	"identity-agent-core/tunnel"
)

// namesARequestMayUse reads, from the source of this module, the names a request
// may carry an identifier under: each member of a JSON body that is declared as
// a string or a list of them and never as anything else, and each query value.
func namesARequestMayUse(t *testing.T) (texts, lists, queries []string) {
	t.Helper()
	declared, asked := map[string]map[string]bool{}, map[string]bool{}
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.Field:
				if n.Tag == nil {
					return true
				}
				tag, _ := strconv.Unquote(n.Tag.Value)
				name, _, _ := strings.Cut(reflect.StructTag(tag).Get("json"), ",")
				if name == "" || name == "-" {
					return true
				}
				kind := "other"
				switch typ := n.Type.(type) {
				case *ast.Ident:
					if typ.Name == "string" {
						kind = "text"
					}
				case *ast.ArrayType:
					if of, ok := typ.Elt.(*ast.Ident); ok && of.Name == "string" {
						kind = "list"
					}
				}
				if declared[name] == nil {
					declared[name] = map[string]bool{}
				}
				declared[name][kind] = true
			case *ast.CallExpr: // r.URL.Query().Get("name")
				get, ok := n.Fun.(*ast.SelectorExpr)
				if !ok || get.Sel.Name != "Get" || len(n.Args) != 1 {
					return true
				}
				of, ok := get.X.(*ast.CallExpr)
				if !ok {
					return true
				}
				query, ok := of.Fun.(*ast.SelectorExpr)
				lit, isLit := n.Args[0].(*ast.BasicLit)
				if ok && isLit && query.Sel.Name == "Query" {
					name, _ := strconv.Unquote(lit.Value)
					asked[name] = true
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, kinds := range declared {
		switch {
		case len(kinds) > 1:
		case kinds["text"]:
			texts = append(texts, name)
		case kinds["list"]:
			lists = append(lists, name)
		}
	}
	for name := range asked {
		queries = append(queries, name)
	}
	return texts, lists, queries
}

// breaksTheRule says how what became of a credential's record breaks the rule
// for it, or nothing. now is nil where the record is gone.
func breaksTheRule(was store.CredentialRecord, now *store.CredentialRecord) string {
	fromOutside := was.Status == store.CredentialReceived || was.Status == store.CredentialPendingInbound
	if now == nil {
		if fromOutside {
			return ""
		}
		return "it is gone"
	}
	status := now.Status
	same := *now
	same.Status = was.Status
	withdrawn := []string{"revoked", "withdrawing", "superseded", "discarded"}
	switch {
	case same != was:
		return "it became another record"
	case status == was.Status:
	case fromOutside && status != store.CredentialReceived:
		return "one from somebody else was made " + status
	case !fromOutside && (was.Status == "revoked" || !slices.Contains(withdrawn, status)):
		return "it was " + was.Status + " and was made " + status
	}
	return ""
}

// aCoreWithCredentials is an Identity Agent that holds a credential of each
// standing, by what it is.
func aCoreWithCredentials(t *testing.T) (*CoreServer, map[string]store.CredentialRecord) {
	t.Helper()
	s := newControllerWorld(t).s
	s.AppCtx = t.Context()
	s.EndpointService = endpoint.New(s.DataStore.(*store.SQLiteStore), 0)
	s.TunnelManager = tunnel.NewManager(tunnel.Config{}, 0)
	if err := s.DataStore.SaveContact(store.ContactRecord{AID: aContactWhoSends, Status: "accepted"}); err != nil {
		t.Fatal(err)
	}
	own := s.thisIdentityAgentsIdentifier()
	records := map[string]store.CredentialRecord{}
	for what, r := range map[string]struct{ issuer, status, ixn string }{
		"received":  {aContactWhoSends, "received", ""},
		"waiting":   {aContactWhoSends, "pending_inbound", ""},
		"withdrawn": {own, "revoked", "Eixn"},
		"own":       {own, "issued", "Eixn"},
	} {
		said, acdc := aCredentialBy(t, r.issuer, what)
		records[what] = store.CredentialRecord{SAID: said, IssuerAID: r.issuer, HolderAID: "Eholder", SchemaSAID: "Eschema",
			AcdcJson: acdc, IxnSAID: r.ixn, IssuedAt: "2026-01-01T00:00:00Z", Status: r.status, Format: "acdc"}
		asItWas(t, s, records[what])
	}
	return s, records
}

// asItWas puts a record in the database as given.
func asItWas(t *testing.T, s *CoreServer, r store.CredentialRecord) {
	t.Helper()
	if _, err := recordDB(t, s).Exec(`INSERT OR REPLACE INTO credentials (said, issuer_aid, holder_aid, schema_said, acdc_json, ixn_said,
		issued_at, status, format) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, r.SAID, r.IssuerAID, r.HolderAID, r.SchemaSAID, r.AcdcJson,
		r.IxnSAID, r.IssuedAt, r.Status, r.Format); err != nil {
		t.Fatal(err)
	}
}

// Every route the core serves is asked, as the owner, about a credential
// received, one waiting, one withdrawn and one issued here: with the
// credential's identifier for each part of its path, and under every name the
// source reads from a body or a query. Whatever a route does, the record keeps
// the rule. Each is asked so under an identifier nothing is held under too, and
// keeps no record there. A route added later is asked the same, with nothing to
// be listed here.
func TestNoRouteBreaksTheRuleForACredentialsRecord(t *testing.T) {
	texts, lists, queries := namesARequestMayUse(t)
	if len(texts) < 200 || len(lists) < 10 || len(queries) < 10 {
		t.Fatalf("%d, %d and %d names were read, so this no longer sees them", len(texts), len(lists), len(queries))
	}
	s, records := aCoreWithCredentials(t)
	type route struct{ method, path string }
	routesOf := func(s *CoreServer) (routes []route) {
		if err := chi.Walk(s.router, func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
			routes = append(routes, route{method, path})
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return routes
	}
	routes := routesOf(s)
	if len(routes) < 100 {
		t.Fatalf("only %d routes were found, so this no longer sees the core's routes", len(routes))
	}
	named := func(said string) (body, query string) {
		all, q := map[string]any{}, url.Values{}
		for _, n := range texts {
			all[n] = said
		}
		for _, n := range lists {
			all[n] = []string{said}
		}
		for _, n := range queries {
			q.Set(n, said)
		}
		b, _ := json.Marshal(all)
		return string(b), "?" + q.Encode()
	}
	// about are the requests to a route about said: by its path alone, and
	// under every name too.
	about := func(r route, said string) []*http.Request {
		path := aRouteParameter.ReplaceAllString(r.path, said)
		body, query := named(said)
		if r.method == http.MethodGet || r.method == http.MethodHead {
			body = ""
		}
		return []*http.Request{local(r.method, path, ""), local(r.method, path+query, body)}
	}
	changed := map[string]bool{}
	for _, r := range routes {
		for what, was := range records {
			for _, req := range about(r, was.SAID) {
				serveWithin(noPanicIn(t, s.router), req)
				if id, err := s.DataStore.GetIdentity(); err != nil || id == nil {
					// A reset: the records go with the identity they belong to.
					s, records = aCoreWithCredentials(t)
					break
				}
				now, err := s.DataStore.GetCredential(was.SAID)
				if err != nil {
					t.Fatal(err)
				}
				if now != nil && *now == was {
					continue
				}
				changed[r.method+" "+r.path] = true
				if broken := breaksTheRule(was, now); broken != "" {
					t.Errorf("%s %s, asked about one %s: %s", r.method, r.path, what, broken)
				}
				asItWas(t, s, was)
			}
		}
		const notHeld = "EnothingIsHeldUnderThisIdentifier"
		for _, req := range about(r, notHeld) {
			serveWithin(noPanicIn(t, s.router), req)
			if now, _ := s.DataStore.GetCredential(notHeld); now != nil {
				t.Errorf("%s %s kept a record where none was held: %+v", r.method, r.path, *now)
				withoutItsRecord(t, s, notHeld)
			}
			if id, err := s.DataStore.GetIdentity(); err != nil || id == nil {
				s, records = aCoreWithCredentials(t)
			}
		}
		// A route may have locked the core or ended its sessions: every later
		// one would then be refused before it did anything.
		if rec := serveWithin(s.router, local("GET", "/api/credentials", "")); rec.Code != http.StatusOK {
			s, records = aCoreWithCredentials(t)
		}
	}
	list := make([]string, 0, len(changed))
	for r := range changed {
		list = append(list, r)
	}
	slices.Sort(list)
	t.Logf("%d routes were asked; these change or remove a record: %s", len(routes), strings.Join(list, ", "))
	if len(list) < 4 {
		t.Errorf("only %v changed a record, so the requests no longer reach what does", list)
	}
}
