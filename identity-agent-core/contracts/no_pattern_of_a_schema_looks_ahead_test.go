package contracts_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
)

// A reader whose patterns cannot look ahead or behind, as Go's cannot, is unable
// to load a schema that does, and then checks nothing with it. So no pattern of
// a published schema looks ahead or behind.
func TestEveryPatternOfAPublishedSchemaIsReadWithoutLookingAhead(t *testing.T) {
	patterns, looks := 0, regexp.MustCompile(`\(\?<?[=!]`)
	var look func(file string, v any)
	look = func(file string, v any) {
		switch v := v.(type) {
		case []any:
			for _, x := range v {
				look(file, x)
			}
		case map[string]any:
			for key, x := range v {
				if p, ok := x.(string); ok && key == "pattern" {
					patterns++
					if looks.MatchString(p) {
						t.Errorf("%s: the pattern %q looks ahead or behind", file, p)
					}
				}
				look(file, x)
			}
		}
	}
	err := fs.WalkDir(os.DirFS("."), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".schema.json") {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var schema any
		if err := json.Unmarshal(data, &schema); err != nil {
			t.Errorf("%s: %v", path, err)
			return nil
		}
		look(path, schema)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if patterns == 0 {
		t.Fatal("no pattern was found")
	}
}
