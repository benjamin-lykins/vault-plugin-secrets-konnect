// Command vault-plugin-secrets-konnect runs the Konnect secrets engine as a
// Vault or OpenBao external plugin.
package main

import (
	"fmt"
	"os"

	hclog "github.com/hashicorp/go-hclog"
	"github.com/hashicorp/vault/sdk/plugin"

	konnectsecrets "github.com/benjamin-lykins/vault-plugin-secrets-konnect"
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "-version" || os.Args[1] == "--version") {
		fmt.Println(konnectsecrets.Version)
		return
	}
	// Vault and OpenBao both negotiate mTLS with plugins automatically, so no
	// TLS provider is needed.
	if err := plugin.ServeMultiplex(&plugin.ServeOpts{
		BackendFactoryFunc: konnectsecrets.Factory,
	}); err != nil {
		hclog.New(&hclog.LoggerOptions{}).Error("plugin shutting down", "error", err)
		os.Exit(1)
	}
}
