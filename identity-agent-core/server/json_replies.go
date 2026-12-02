package server

import (
	"net/http"
	"strings"

	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/secureenclave"
)

// How a handler answers in JSON. Every route uses these, whichever part of the
// Identity Agent it belongs to.

func writeJSON(w http.ResponseWriter, v interface{}) {
	writeJSONStatus(w, http.StatusOK, v)
}

func jsonResponse(w http.ResponseWriter, data interface{}) {
	writeJSONStatus(w, http.StatusOK, data)
}

// writeJSONStatus writes v as JSON with a status. jsonResponse is it at 200.
func writeJSONStatus(w http.ResponseWriter, status int, v interface{}) {
	jsonreply.Write(w, status, v)
}

func jsonError(w http.ResponseWriter, message string, status int) {
	body := map[string]string{"error": message}
	// As writeError does: no root seed stored here is said by its code.
	if strings.Contains(message, secureenclave.ErrNoRootSeed.Error()) {
		body["code"] = noRootSeedCode
	}
	jsonreply.Write(w, status, body)
}
