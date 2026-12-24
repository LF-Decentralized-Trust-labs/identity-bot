package server

import (
	"go/constant"
	"go/token"
	"go/types"
	"net/http"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/callgraph/vta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// Every route the gate opens to a controller is followed, from its handler,
// through the calls this module's code and keri-go can make. One that can reach
// a use of the owner's keys must be on the owner-only list (controllerOwnerOnly,
// ADR-050).
//
// The routes come from the router and the calls from the source, so a route
// added next month is judged without anybody naming it here. What counts as a
// use of the owner's keys:
//
//   - making a key a person owns a machine or an organisation with: any function
//     that gives keyderivation.MachineOwner or keyderivation.OrganisationOwner
//     as the purpose, in a call or in a field, or a purpose the source does not
//     tell;
//   - signing an event of an owner identity's log;
//   - opening or handing over the key that opens a backup;
//   - making a rotation, or committing a prepared event to a key log.
//
// It does not judge the rest of the list: what a route signs with the identity's
// own key, an interaction in its log, an event stored as it came, a sealed
// request, an archive handed over. A controller may do some of those by decision
// (ADR-050), and which are the owner's stays a judgement made on the list.
//
// Public routes are left out. The gate asks nothing about a controller there:
// each checks for itself what the request carries.
//
// It reads the source, so it says what a handler can reach, not what it does
// on a given request. What it does not see is in the limits table of ADR-050
// Amendment 8.
func TestARouteThatUsesTheOwnersKeysIsOwnerOnly(t *testing.T) {
	calls := readTheCalls(t)
	stops := calls.whereToStop(t)
	reaches := calls.whatReaches(calls.usesOfTheOwnersKeys(t), stops)
	for fn := range stops {
		if _, does := reaches[fn]; !does {
			t.Errorf("%s no longer leads to a use of the owner's keys: take it out of whereToStop", fn)
		}
	}

	judged, found := 0, map[string]bool{}
	router := newAuthTestServer(t).buildRouter()
	// Middleware put round every route is on no route's own way, so all there is
	// in this repository is judged, by its shape.
	for fn := range calls.all {
		if _, does := reaches[fn]; does && isMiddleware(fn.Signature) {
			t.Errorf("%s is middleware and can use the owner's keys: do that work in a handler\n\t%s", fn, theWay(reaches, fn))
		}
	}
	err := chi.Walk(router, func(method, pattern string, h http.Handler, around ...func(http.Handler) http.Handler) error {
		if classify(method, pattern) == accessPublic || method == http.MethodOptions {
			return nil
		}
		route := method + " " + pattern
		if len(around) != len(router.Middlewares()) {
			t.Errorf("%s: middleware of its own runs around it, which is not followed: do that work in the handler", route)
		}
		fn := calls.handler(h)
		if fn == nil {
			t.Errorf("%s: what it does is not known, because its handler has no name of its own: "+
				"give the route a named function or a method, not one written in place or wrapped round another", route)
			return nil
		}
		judged++
		if _, does := reaches[fn]; !does {
			return nil
		}
		found[route] = true
		if _, closed := isOwnerOnly(method, pattern); !closed {
			t.Errorf("%s is open to a controller and can use the owner's keys:\n\t%s\n"+
				"Put it on controllerOwnerOnly with its reason, and record it in ADR-050.", route, theWay(reaches, fn))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// One route for each kind of use, so a check that has stopped seeing one
	// fails here rather than passing for having found nothing.
	for _, route := range []string{
		"POST /api/machines/owner/sign",                 // a machine owner's key
		"POST /api/machines/owner-identity",             // the same, its purpose given in a field
		"POST /api/redeemed-invites/ceremony-signature", // an organisation owner's key
		"POST /api/pairing/adopt",                       // an owner identity's log
		"POST /api/restore/device/look",                 // opens a backup's key
		"POST /api/restore/device/approve",              // hands it over
		"POST /api/rotation",                            // makes a rotation
		"POST /api/events/commit",                       // commits a prepared event
	} {
		if !found[route] {
			t.Errorf("%s uses the owner's keys and was not seen to, so this check no longer sees that kind of use", route)
		}
	}
	t.Logf("%d routes followed, %d use the owner's keys", judged, len(found))
}

const (
	thisModule = "identity-agent-core/"
	keriGo     = "github.com/grapeid/keri-go"
)

// theCalls is this server's source as functions and the calls between them.
type theCalls struct {
	prog  *ssa.Program
	graph *callgraph.Graph
	all   map[*ssa.Function]bool
	named map[string]*ssa.Function
}

// readTheCalls reads this package, every package of this module it is built
// from, and keri-go, for the calls they make. What lies beyond those holds no
// use of the owner's keys. It is read from source too, for its types alone: the
// compiler's own summaries of it change form with the Go version.
func readTheCalls(t *testing.T) *theCalls {
	t.Helper()
	// Collected often: this holds far more than any other test here.
	defer debug.SetGCPercent(debug.SetGCPercent(20))
	builtFrom, err := packages.Load(&packages.Config{Mode: packages.NeedName | packages.NeedImports | packages.NeedDeps}, ".")
	if err != nil {
		t.Fatalf("reading what this package is built from: %v", err)
	}
	var ours []string
	packages.Visit(builtFrom, nil, func(p *packages.Package) {
		if strings.HasPrefix(p.PkgPath, thisModule) || strings.HasPrefix(p.PkgPath, keriGo) {
			ours = append(ours, p.PkgPath)
		}
	})
	pkgs, err := packages.Load(&packages.Config{Mode: packages.LoadAllSyntax}, ours...)
	if err != nil {
		t.Fatalf("reading the source: %v", err)
	}
	if packages.PrintErrors(pkgs) > 0 {
		t.Fatal("the source does not load, so nothing was checked")
	}
	prog, _ := ssautil.Packages(pkgs, ssa.InstantiateGenerics)
	prog.Build()
	c := &theCalls{prog: prog, all: ssautil.AllFunctions(prog), named: map[string]*ssa.Function{}}
	c.graph = vta.CallGraph(c.all, cha.CallGraph(prog))
	for fn := range c.all {
		c.named[fn.String()] = fn
	}
	return c
}

func (c *theCalls) mustFind(t *testing.T, name string) *ssa.Function {
	t.Helper()
	fn := c.named[name]
	if fn == nil {
		t.Fatalf("%s is not in the source any more: name here what does its work now", name)
	}
	return fn
}

// usesOfTheOwnersKeys are the functions that use one of the owner's keys
// themselves, each with what it does.
func (c *theCalls) usesOfTheOwnersKeys(t *testing.T) map[*ssa.Function]string {
	t.Helper()
	uses := map[*ssa.Function]string{
		c.mustFind(t, "(*"+thisModule+"server.CoreServer).signWithPermit"): "signs an event of an owner identity's log",
		c.mustFind(t, thisModule+"keyderivation.MachineOwnerSealKey"):      "makes the key that opens an owner's backups",
		c.mustFind(t, thisModule+"backup.SealContentKey"):                  "hands over the key that opens a backup",
		c.mustFind(t, "(*"+thisModule+"keriengine.Engine).Commit"):         "commits a prepared event to a key log",
		c.mustFind(t, keriGo+".BuildRotation"):                             "makes a rotation",
		c.mustFind(t, keriGo+".BuildDelegatedRotation"):                    "makes a rotation",
		c.mustFind(t, thisModule+"backup.OpenContentKey"):                  "opens the key that opens a backup",
	}
	keys := c.prog.ImportedPackage(thisModule + "keyderivation")
	owners := map[string]constant.Value{}
	for _, name := range []string{"MachineOwner", "OrganisationOwner"} {
		k := keys.Const(name)
		if k == nil {
			t.Fatalf("keyderivation.%s is gone: name here the purpose of the owner's keys", name)
		}
		owners[name] = k.Value.Value
	}
	purpose := keys.Type("Purpose").Type()
	for fn := range c.all {
		for _, b := range fn.Blocks {
			for _, in := range b.Instrs {
				// Comparing a purpose with an owner's makes no key.
				if _, compares := in.(*ssa.BinOp); compares {
					continue
				}
				if v, ok := in.(ssa.Value); ok && v.Type() == purpose && !isOnlyCompared(v) && cannotBeTold(v) {
					uses[fn] = "makes a key for a purpose the source does not tell"
				}
				for _, op := range in.Operands(nil) {
					k, ok := (*op).(*ssa.Const)
					if !ok || k.Value == nil || k.Type() != purpose {
						continue
					}
					for name, v := range owners {
						if constant.Compare(k.Value, token.EQL, v) {
							uses[fn] = "makes the owner's key (keyderivation." + name + ")"
						}
					}
				}
			}
		}
	}
	// What a package variable starts with is read by whoever names the variable,
	// which is not followed.
	for fn, does := range uses {
		if fn.Synthetic == "package initializer" {
			t.Errorf("%s: a package variable %s: give the purpose where the key is made", fn, does)
		}
	}
	return uses
}

// isMiddleware is whether a function has the shape func(http.Handler) http.Handler.
func isMiddleware(sig *types.Signature) bool {
	handler := func(of *types.Tuple) bool { return of.Len() == 1 && of.At(0).Type().String() == "net/http.Handler" }
	return handler(sig.Params()) && handler(sig.Results())
}

// cannotBeTold is whether v, a key's purpose, is made from a number or read from
// a package variable. A purpose that comes through a parameter, a field or a
// result is counted where its constant is given; one a library wrote into a
// variable, as a decoder does, is not seen.
func cannotBeTold(v ssa.Value) bool {
	for {
		switch at := v.(type) {
		case *ssa.Convert, *ssa.ChangeType, *ssa.MultiConvert, *ssa.TypeAssert, *ssa.Global:
			return true
		case *ssa.UnOp:
			v = at.X
		case *ssa.FieldAddr:
			v = at.X
		case *ssa.IndexAddr:
			v = at.X
		case *ssa.Field:
			v = at.X
		case *ssa.Index:
			v = at.X
		case *ssa.Lookup:
			v = at.X
		case *ssa.Extract:
			v = at.Tuple
		default:
			return false
		}
	}
}

func isOnlyCompared(v ssa.Value) bool {
	for _, r := range *v.Referrers() {
		if _, compares := r.(*ssa.BinOp); !compares {
			return false
		}
	}
	return true
}

// whereToStop are the functions a route is not followed into, each with why
// reaching it gives whoever asked no use of the owner's keys. One is allowed
// only here, by name, and only while there is still something behind it.
func (c *theCalls) whereToStop(t *testing.T) map[*ssa.Function]string {
	t.Helper()
	server := "(*" + thisModule + "server.CoreServer)."
	return map[*ssa.Function]string{
		c.mustFind(t, thisModule+"server.relayEnrolmentSeed"): "makes the key of a relay enrolment for the purpose recorded with it, " +
			"and refuses every purpose but a relay's and a contact's",
		c.mustFind(t, server+"kickWitnessing"): "wakes this agent's own round with its witnesses, which runs without being asked " +
			"and takes up only what they hold",
		c.mustFind(t, server+"signReservedOwnerLogEvent"): "the engine's signer signs in an owner identity's log only what " +
			"signWithPermit has just allowed, and that is counted as the use",
		c.mustFind(t, server+"ownerIdentityPublicKey"): "answers only the public half of the key",
		c.mustFind(t, server+"thisOwnerAgreed"):        "answers only whether a key log carries this owner's signature, from public halves",
		c.mustFind(t, keriGo+".SelfTest"):              "builds the library's own test events, from keys anybody can read",
		c.mustFind(t, thisModule+"backup.verifyArchiveOpens"): "opens the archive this agent has just made to see that it opens, " +
			"and answers only whether it does",
	}
}

// whatReaches is every function that can come to one of uses without going
// through one of stops, with the next step on its way there (nil at the use).
func (c *theCalls) whatReaches(uses, stops map[*ssa.Function]string) map[*ssa.Function]*ssa.Function {
	callers := map[*ssa.Function][]*ssa.Function{}
	for fn := range c.all {
		c.eachReached(fn, func(to *ssa.Function) { callers[to] = append(callers[to], fn) })
	}
	next := map[*ssa.Function]*ssa.Function{}
	var queue []*ssa.Function
	for fn := range uses {
		next[fn] = nil
		queue = append(queue, fn)
	}
	for len(queue) > 0 {
		at := queue[0]
		queue = queue[1:]
		if _, stop := stops[at]; stop {
			continue
		}
		for _, from := range callers[at] {
			if _, seen := next[from]; !seen {
				next[from] = at
				queue = append(queue, from)
			}
		}
	}
	return next
}

// eachReached gives every function fn calls, or hands to another to call.
//
// A function handed over is counted where it is handed over, and a call of
// what a function was handed is not followed: the one background runner is
// handed all the work there is, and following it from every caller would have
// each route do everything. A function put in a field is not counted there; it
// is found where the field is called.
//
// A request passed on to a router is followed no further than the router, whose
// code is not read here: the request meets the gate again.
func (c *theCalls) eachReached(fn *ssa.Function, reached func(*ssa.Function)) {
	if n := c.graph.Nodes[fn]; n != nil {
		for _, e := range n.Out {
			if e.Site == nil {
				continue
			}
			if call := e.Site.Common(); !call.IsInvoke() && wasHandedOver(call.Value) {
				continue
			}
			reached(e.Callee.Func)
		}
	}
	for _, b := range fn.Blocks {
		for _, in := range b.Instrs {
			if keptInAField(in) {
				continue
			}
			for _, op := range in.Operands(nil) {
				if to, ok := (*op).(*ssa.Function); ok {
					reached(to)
				}
			}
		}
	}
}

// wasHandedOver is whether v is a function its caller, or the function around
// it, gave to be called.
func wasHandedOver(v ssa.Value) bool {
	switch v := v.(type) {
	case *ssa.Parameter, *ssa.FreeVar:
		return true
	case *ssa.UnOp:
		_, ok := v.X.(*ssa.FreeVar)
		return ok
	}
	return false
}

// keptInAField is whether in only puts a function in a field.
func keptInAField(in ssa.Instruction) bool {
	switch in := in.(type) {
	case *ssa.Store:
		_, ok := in.Addr.(*ssa.FieldAddr)
		return ok
	case *ssa.MakeClosure:
		if in.Referrers() == nil || len(*in.Referrers()) == 0 {
			return false
		}
		for _, r := range *in.Referrers() {
			if s, ok := r.(*ssa.Store); !ok || !keptInAField(s) {
				return false
			}
		}
		return true
	}
	return false
}

// handler is the function in the source that h runs, or nil where h is not a
// function with a name of its own: one written in place, or wrapped round
// another, does not say here which code it runs.
func (c *theCalls) handler(h http.Handler) *ssa.Function {
	v := reflect.ValueOf(h)
	if v.Kind() != reflect.Func {
		return nil
	}
	name := runtime.FuncForPC(v.Pointer()).Name()
	// A method handed over as a value: pkg.(*Type).Method-fm.
	if method, ok := strings.CutSuffix(name, "-fm"); ok {
		pkg, rest, _ := strings.Cut(method, ".(*")
		return c.named["(*"+pkg+"."+rest]
	}
	return c.named[name]
}

// theWay is the way from fn to the use it reaches, in words.
func theWay(next map[*ssa.Function]*ssa.Function, fn *ssa.Function) string {
	var steps []string
	for ; fn != nil; fn = next[fn] {
		steps = append(steps, fn.String())
	}
	return strings.Join(steps, " > ")
}
