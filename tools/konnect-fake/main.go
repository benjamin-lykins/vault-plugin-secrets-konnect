// Command konnect-fake serves the in-memory fake Konnect Identity API for
// local smoke tests against a real Vault or OpenBao dev server.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"

	"github.com/benjamin-lykins/vault-plugin-secrets-konnect/internal/konnect/fake"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8787", "listen address")
	token := flag.String("token", "kpat_dev", "admin bearer token to accept")
	flag.Parse()

	f := fake.New(*token)
	mux := http.NewServeMux()
	mux.Handle("/v3/", f)
	// Test hooks, not part of the Konnect API.
	mux.HandleFunc("/_fake/calls", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(f.Calls())
	})
	mux.HandleFunc("/_fake/accounts", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]int{"count": f.AccountCount()})
	})
	log.Printf("fake Konnect API on http://%s (admin token %q)", *addr, *token)
	log.Fatal(http.ListenAndServe(*addr, mux))
}
