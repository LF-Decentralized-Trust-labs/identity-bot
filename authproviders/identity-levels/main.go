// Identity Levels AuthProvider stub (the contract). It measures nothing yet, and says so.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
)

const contractVersion = "ap-1"

func main() {
	port := os.Getenv("AUTH_PROVIDER_PORT")
	if port == "" {
		port = "9998"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", handleHealth)
	mux.HandleFunc("/score", handleScore)
	mux.HandleFunc("/check", handleCheck)
	addr := "127.0.0.1:" + port
	log.Printf("[identity-levels] listening on %s (contract stub)", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]interface{}{
		"status":         "active",
		"provider":       "identity_levels",
		"version":        "1.0.0",
		"contract":       contractVersion,
		"secure_enclave": false,
	})
}

func handleScore(w http.ResponseWriter, _ *http.Request) {
	writeNotMeasured(w)
}

func handleCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeNotMeasured(w)
}

// writeNotMeasured answers that there is no score. Contract ap-1 makes the score
// a whole number in every score answer, so an answer without one is an error; a
// caller reads it as unknown, never as a low score or a check passed.
func writeNotMeasured(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":    "not_measured",
		"detail":   "this provider has not measured a score",
		"provider": "identity_levels",
	})
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
