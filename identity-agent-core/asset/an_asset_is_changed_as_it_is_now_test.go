package asset

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

// whileItChanges runs other while the asset id is being changed: from after it
// was read until other is done, or has clearly had to wait.
func whileItChanges(t *testing.T, h *Handler, id string, change func(*Asset), other func()) {
	t.Helper()
	done := make(chan struct{})
	if err := h.ChangeAsset(id, func(a *Asset) {
		go func() { defer close(done); other() }()
		select {
		case <-done:
		case <-time.After(200 * time.Millisecond):
		}
		change(a)
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the other change never came through")
	}
}

// Fails for a writer that does not hold the lock from its read to its write: of
// two changes at once, both are kept.
func TestOfTwoChangesAtOnceBothAreKept(t *testing.T) {
	limits := map[string]interface{}{"app.network.request": map[string]interface{}{"host": []interface{}{"a.example"}}}
	const relay = "EAbcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
	for name, w := range map[string]struct {
		kind  string
		write func(h *Handler, r http.Handler) error
		kept  func(a Asset) bool
	}{
		"who may sign in": {"app", func(_ *Handler, r http.Handler) error {
			do(r, "PUT", "/assets/a/policy", `{"mode":"open"}`)
			return nil
		}, func(a Asset) bool { return a.Policy.Mode == EnrollmentOpen }},
		"what its grant gives": {"app", func(h *Handler, _ http.Handler) error {
			_, err := h.SetAppGrant("a", []string{"app.network.request"}, nil)
			return err
		}, func(a Asset) bool { return len(a.Capabilities) == 1 }},
		"how long a sign-in lasts": {"app", func(h *Handler, _ http.Handler) error {
			_, err := h.SetSignInLifetime("a", 24)
			return err
		}, func(a Asset) bool { return a.SignInLifetimeHours == 24 }},
		"whether a hardware key is needed": {"app", func(h *Handler, _ http.Handler) error {
			_, err := h.SetRequireHardwareKey("a", true)
			return err
		}, func(a Asset) bool { return a.RequireHardwareKey }},
		"its relay identifier": {"app", func(h *Handler, _ http.Handler) error {
			_, err := h.SetRelayID("a", relay)
			return err
		}, func(a Asset) bool { return a.RelayID == relay }},
		"its back end": {"app", func(h *Handler, _ http.Handler) error {
			_, err := h.SetBackEnd("a", "https://a.example")
			return err
		}, func(a Asset) bool { return a.BackEnd == "https://a.example" }},
		"the front ends it offers": {"app", func(_ *Handler, r http.Handler) error {
			do(r, "PUT", "/assets/a/front-ends/offered", `{"device_front_ends":["browser"]}`)
			return nil
		}, func(a Asset) bool { return a.FrontEndsDeclared }},
		"an AI agent's configuration": {"ai_agent", func(h *Handler, _ http.Handler) error {
			_, err := h.UpdateAgentConfig("a", &AgentConfig{})
			return err
		}, func(a Asset) bool { return a.AgentConfig != nil }},
		"an AI agent's capabilities": {"ai_agent", func(h *Handler, _ http.Handler) error {
			_, err := h.SetAgentCapabilities("a", []string{"x.y"})
			return err
		}, func(a Asset) bool { return len(a.Capabilities) == 1 }},
		"an AI agent's limits": {"ai_agent", func(h *Handler, _ http.Handler) error {
			_, err := h.SetAgentGrantConstraints("a", limits)
			return err
		}, func(a Asset) bool { return reflect.DeepEqual(a.GrantConstraints, limits) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, _ := aLifetimeHandler(t, Asset{ID: "a", AssetType: w.kind})
			r := chi.NewRouter()
			r.Put("/assets/{id}/policy", h.HandleUpdatePolicy)
			r.Put("/assets/{id}/front-ends/offered", h.HandleSetOfferedFrontEnds)
			whileItChanges(t, h, "a", func(a *Asset) { a.DisplayName = "renamed" }, func() {
				if err := w.write(h, r); err != nil {
					t.Error(err)
				}
			})
			if got := mustGet(t, h, "a"); got.DisplayName != "renamed" || !w.kept(got) {
				t.Fatalf("one of two changes at once was lost: %+v", got)
			}
		})
	}
}

// Fails if an asset is removed on what was read before it was approved.
func TestAnAssetApprovedMeanwhileIsNotRemoved(t *testing.T) {
	h, _ := aLifetimeHandler(t, Asset{ID: "a", ApprovalPending: true}, Asset{ID: "b", ApprovalPending: true})
	whileItChanges(t, h, "a", func(a *Asset) { a.ApprovalPending = false }, func() {
		if removed, err := h.RemoveAwaitingApproval("a"); removed || err != nil {
			t.Errorf("removed %v, %v", removed, err)
		}
	})
	mustGet(t, h, "a")
	if removed, err := h.RemoveAwaitingApproval("b"); !removed || err != nil {
		t.Fatalf("one still waiting: removed %v, %v", removed, err)
	}
}

// Fails if a change or a removal that could not be saved is in force: what is
// answered as not done is not done, here as in the file.
func TestAChangeThatCouldNotBeSavedIsNotInForce(t *testing.T) {
	h, r := aLifetimeHandler(t, Asset{ID: "a", AssetType: "app", SignInLifetimeHours: 24}, Asset{ID: "g", AssetType: "ai_agent"})
	r.(chi.Router).Put("/assets/{id}/policy", h.HandleUpdatePolicy)
	// A folder where the file belongs: nothing can be put in its place.
	if err := os.Remove(h.Store.assetsPath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(h.Store.assetsPath, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := h.SetSignInLifetime("a", 720); err == nil || mustGet(t, h, "a").SignInLifetimeHours != 24 {
		t.Errorf("a change: %v, and %d hours", err, mustGet(t, h, "a").SignInLifetimeHours)
	}
	if rec := do(r, "PUT", "/assets/a/policy", `{"mode":"open"}`); rec.Code != http.StatusInternalServerError || mustGet(t, h, "a").Policy.Mode != "" {
		t.Errorf("who may sign in: answered %d, and it is %q", rec.Code, mustGet(t, h, "a").Policy.Mode)
	}
	if _, err := h.UpdateAgentConfig("g", &AgentConfig{}); err == nil || mustGet(t, h, "g").AgentConfig != nil {
		t.Errorf("an AI agent's configuration: %v", err)
	}
	if err := h.Store.UpsertAsset(Asset{ID: "new"}); err == nil {
		t.Error("a new asset that could not be saved was answered as kept")
	}
	if _, held, _ := h.Store.GetAsset("new"); held {
		t.Error("a new asset that could not be saved is held")
	}
	if err := h.Store.DeleteAsset("a"); err == nil {
		t.Error("a removal that could not be saved was answered as done")
	}
	mustGet(t, h, "a")
}

// Fails if an asset that is kept is changed without the lock, or if what holds
// the lock calls something that takes it, which would wait for itself for ever.
// It reads the code of this package and of the server, tests aside.
func TestAKeptAssetIsChangedUnderTheLockWhichIsTakenOnce(t *testing.T) {
	type fn struct {
		where string
		calls map[string]bool
		locks bool
		// inChange is what the functions handed to ChangeAsset call.
		inChange map[string]bool
	}
	read := func(dir string) (out map[string]*fn) {
		out = map[string]*fn{}
		pkgs, err := parser.ParseDir(token.NewFileSet(), dir, func(f fs.FileInfo) bool { return !strings.HasSuffix(f.Name(), "_test.go") }, 0)
		if err != nil {
			t.Fatal(err)
		}
		called := func(c *ast.CallExpr) (on, name string) {
			switch f := c.Fun.(type) {
			case *ast.Ident:
				return "", f.Name
			case *ast.SelectorExpr:
				if x, ok := f.X.(*ast.Ident); ok {
					on = x.Name
				}
				return on, f.Sel.Name
			}
			return "", ""
		}
		for _, p := range pkgs {
			for file, tree := range p.Files {
				for _, d := range tree.Decls {
					fd, ok := d.(*ast.FuncDecl)
					if !ok || fd.Body == nil {
						continue
					}
					f := &fn{where: filepath.Base(file) + " " + fd.Name.Name, calls: map[string]bool{}, inChange: map[string]bool{}}
					ast.Inspect(fd.Body, func(n ast.Node) bool {
						c, ok := n.(*ast.CallExpr)
						if !ok {
							return true
						}
						on, name := called(c)
						f.calls[name] = true
						f.locks = f.locks || on == "frontEndsMu" && name == "Lock"
						if name == "ChangeAsset" {
							for _, a := range c.Args {
								ast.Inspect(a, func(n ast.Node) bool {
									if c, ok := n.(*ast.CallExpr); ok {
										_, name := called(c)
										f.inChange[name] = true
									}
									return true
								})
							}
						}
						return true
					})
					out[f.where] = f
				}
			}
		}
		return out
	}
	here, server := read("."), read("../server")
	takes := map[string]bool{} // every function here that takes the lock, itself or through another
	for grew := true; grew; {
		grew = false
		for where, f := range here {
			name := where[strings.LastIndex(where, " ")+1:]
			for c := range f.calls {
				if (f.locks || takes[c]) && !takes[name] {
					takes[name], grew = true, true
				}
			}
		}
	}
	if !takes["ChangeAsset"] || !takes["HandleSetSignInLifetime"] || len(server) < 100 {
		t.Fatalf("the code was not read: %v, %d functions of the server", takes, len(server))
	}
	for _, f := range here {
		if f.calls["UpsertAsset"] && !f.locks && (f.calls["GetAsset"] || f.calls["AppAsChanged"] || f.calls["appForFrontEnds"]) {
			t.Errorf("%s reads an asset and saves it without the lock", f.where)
		}
		for c := range f.calls {
			if f.locks && takes[c] {
				t.Errorf("%s holds the lock and calls %s, which takes it", f.where, c)
			}
		}
	}
	for _, f := range server {
		if f.calls["UpsertAsset"] || f.calls["DeleteAsset"] {
			t.Errorf("%s saves or removes an asset itself: use ChangeAsset or RemoveAwaitingApproval", f.where)
		}
		for c := range f.inChange {
			if takes[c] {
				t.Errorf("%s changes an asset and in that calls %s, which takes the lock", f.where, c)
			}
		}
	}
}
