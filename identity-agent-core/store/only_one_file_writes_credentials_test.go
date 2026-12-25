package store

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// unknownPart stands in a statement's text for what is known only when it runs.
const unknownPart = "\x00"

// sqlWrite matches a statement that writes to, empties or drops a table: in the
// first group its verb, in the second the table, or unknownPart.
var sqlWrite = regexp.MustCompile("(?is)\\b(insert(?:\\s+or\\s+\\w+)?\\s+into|replace\\s+into|update(?:\\s+or\\s+\\w+)?|delete\\s+from|" +
	"drop\\s+table(?:\\s+if\\s+exists)?|alter\\s+table)\\s+(?:[\"`'\\[]?[\\w\x00]+[\"`'\\]]?\\s*\\.\\s*)?[\"`'\\[]?(\\w+|\x00)")

var (
	sqlComment = regexp.MustCompile(`(?s)/\*.*?\*/|--[^\n]*`)
	formatVerb = regexp.MustCompile(`%[-+# 0-9.\[\]]*[a-zA-Z]`)
	updateSets = regexp.MustCompile(`(?is)\bset\b`)
	addsColumn = regexp.MustCompile("(?is)^[\"`'\\]]?\\s+add\\s+column\\b")
)

// writesOf is what a statement's text writes to: the credentials table, and a
// table whose name is known only when it runs.
func writesOf(text string) (credentials, chosen bool) {
	text = sqlComment.ReplaceAllString(text, " ")
	for _, m := range sqlWrite.FindAllStringSubmatchIndex(text, -1) {
		verb, table, rest := strings.ToLower(text[m[2]:m[3]]), text[m[4]:m[5]], text[m[1]:]
		switch {
		case strings.HasPrefix(verb, "alter") && addsColumn.MatchString(rest):
		case strings.HasSuffix(strings.TrimSpace(rest), "WHERE 0"): // changes no row
		case strings.EqualFold(table, "credentials"):
			credentials = true
		case table == unknownPart && (!strings.HasPrefix(verb, "update") || updateSets.MatchString(rest)):
			chosen = true
		}
	}
	return credentials, chosen
}

// textOf is the text an expression makes: its literals and the constants given,
// joined, with unknownPart for the rest.
func textOf(e ast.Expr, constants map[string]string) string {
	switch e := e.(type) {
	case *ast.BasicLit:
		if s, err := strconv.Unquote(e.Value); err == nil && e.Kind == token.STRING {
			return s
		}
	case *ast.ParenExpr:
		return textOf(e.X, constants)
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			return textOf(e.X, constants) + textOf(e.Y, constants)
		}
	case *ast.Ident:
		if s, ok := constants[e.Name]; ok {
			return s
		}
	}
	return unknownPart
}

// credentialWritesIn finds, in one package's files, every statement that writes
// to the credentials table and every one on a table chosen when it runs that is
// not behind notTheCredentialsTable. The file that declares that holds the rule:
// inRule is how many statements it has.
func credentialWritesIn(t *testing.T, files map[string][]byte) (found []string, inRule int) {
	t.Helper()
	fset := token.NewFileSet()
	parsed, constants := map[string]*ast.File{}, map[string]string{}
	for name, src := range files {
		file, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		parsed[name] = file
		for _, d := range file.Decls {
			gen, ok := d.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				v := spec.(*ast.ValueSpec)
				for i, id := range v.Names {
					if i < len(v.Values) {
						constants[id.Name] = textOf(v.Values[i], constants)
					}
				}
			}
		}
	}
	for _, file := range parsed {
		isRule := false
		for _, d := range file.Decls {
			f, ok := d.(*ast.FuncDecl)
			isRule = isRule || ok && f.Name.Name == "notTheCredentialsTable"
		}
		for _, d := range file.Decls {
			guarded := token.Pos(0) // where the function first asks about the table
			ast.Inspect(d, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok && guarded == 0 {
					if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "notTheCredentialsTable" {
						guarded = call.Pos()
					}
				}
				return true
			})
			ast.Inspect(d, func(n ast.Node) bool {
				e, ok := n.(ast.Expr)
				if !ok {
					return true
				}
				_, joined := e.(*ast.BinaryExpr)
				if _, literal := e.(*ast.BasicLit); !literal && !joined {
					return true
				}
				credentials, chosen := writesOf(formatVerb.ReplaceAllString(textOf(e, constants), unknownPart))
				at := fset.Position(e.Pos()).String()
				switch {
				case credentials && isRule:
					inRule++
				case credentials:
					found = append(found, at+" writes to the credentials table")
				case chosen && (guarded == 0 || guarded > e.Pos()):
					found = append(found, at+" writes to a table chosen when it runs, and does not ask notTheCredentialsTable first")
				}
				return !joined // its parts are read with it
			})
		}
	}
	return found, inRule
}

// Every statement in this module that writes to the credentials table is in the
// file that holds the rule for a credential's record. They are found by reading
// the source: a new one anywhere else fails this the day it is added, and so
// does one on a table whose name is not in the text, unless it refuses that
// table first.
func TestEveryStatementOnTheCredentialsTableIsInTheRule(t *testing.T) {
	packages := map[string]map[string][]byte{}
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		sql := strings.HasSuffix(path, ".sql")
		if !sql && (!strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go")) {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if sql {
			if credentials, _ := writesOf(string(raw)); credentials {
				t.Errorf("%s writes to the credentials table", path)
			}
			return nil
		}
		dir := filepath.Dir(path)
		if packages[dir] == nil {
			packages[dir] = map[string][]byte{}
		}
		packages[dir][path] = raw
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	statements := 0
	for _, files := range packages {
		found, inRule := credentialWritesIn(t, files)
		statements += inRule
		for _, f := range found {
			t.Error(f)
		}
	}
	if len(packages) < 20 || statements < 4 {
		t.Fatalf("%d packages and %d statements of the rule were read, so this no longer sees them", len(packages), statements)
	}
}

// The search sees a write in each form a statement takes, and takes no other for
// one.
func TestTheSearchForCredentialWritesSeesThem(t *testing.T) {
	const head = "package p\nconst table = \"credentials\"\nfunc notNamed(x string) {\n"
	for _, code := range []string{
		"run(`UPDATE credentials SET status = ? WHERE said = ?`)", "run(`delete /* all */ from\n main.\"credentials\"`)",
		"run(\"INSERT OR REPLACE INTO \" + table + \" (said) VALUES (?)\")", "run(`REPLACE INTO [credentials] VALUES (1)`)",
		"run(`DROP TABLE IF EXISTS credentials`)", "run(`ALTER TABLE credentials DROP COLUMN status`)",
		"run(\"DELETE FROM \" + x)", "run(fmt.Sprintf(`UPDATE %q SET status = 'revoked'`, x))", "run(fmt.Sprintf(`DELETE FROM %s.credentials`, x))",
		"run(`CREATE TRIGGER r AFTER INSERT ON contacts BEGIN UPDATE credentials SET status = 'x'; END`)",
		"run(\"DELETE FROM \" + x); notTheCredentialsTable(x)",
	} {
		if found, _ := credentialWritesIn(t, map[string][]byte{"p.go": []byte(head + code + "\n}")}); len(found) == 0 {
			t.Errorf("not seen: %s", code)
		}
	}
	for _, code := range []string{
		"run(`SELECT * FROM credentials`)", "run(`UPDATE credential_schemas SET said = ''`)", "run(`ALTER TABLE credentials ADD COLUMN x TEXT`)",
		"run(`INSERT INTO other SELECT said FROM credentials`)", "notTheCredentialsTable(x); run(\"DELETE FROM \" + x)",
		"run(fmt.Sprintf(`could not update %s`, x))", "run(fmt.Sprintf(`UPDATE \"%s\" SET rowid = rowid WHERE 0`, x))",
	} {
		if found, _ := credentialWritesIn(t, map[string][]byte{"p.go": []byte(head + code + "\n}")}); len(found) != 0 {
			t.Errorf("taken for a write: %s: %v", code, found)
		}
	}
}
