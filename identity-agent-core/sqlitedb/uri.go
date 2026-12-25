package sqlitedb

import (
	"net/url"
	"path/filepath"
	"strings"
)

// URI names the database file at path for the driver, with params. Every
// character of path is escaped, so a name that holds ?, # or % opens that file
// and no other.
func URI(path string, params ...string) string {
	escaped := (&url.URL{Path: filepath.ToSlash(path)}).EscapedPath()
	prefix := "file:"
	switch {
	case filepath.VolumeName(path) != "" && !strings.HasPrefix(escaped, "/"):
		prefix = "file:///" // a drive letter
	case strings.HasPrefix(escaped, "/"):
		prefix = "file://"
	}
	if len(params) == 0 {
		return prefix + escaped
	}
	return prefix + escaped + "?" + strings.Join(params, "&")
}
