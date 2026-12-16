package konnectsecrets

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/hashicorp/vault/sdk/helper/template"
)

const (
	defaultNameTemplate = `{{ printf "%s-%s-%s-%s" .Prefix (.RoleName | truncate 24) (.DisplayName | truncate 24) (random 8) | lowercase }}`

	defaultDescriptionTemplate = `Issued by Vault/OpenBao role "{{ .RoleName }}" to "{{ .DisplayName }}" ({{ if .EntityID }}entity {{ .EntityID }}, {{ end }}mount {{ .MountAccessor }}). Deleted when the lease is revoked.`

	// Konnect does not document a name limit; keep names short enough to
	// read in the UI and to stay clear of any server-side cap.
	maxNameLength = 100
	maxDescLength = 250
)

var (
	validNamePart = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	nameCleaner   = regexp.MustCompile(`[^a-z0-9_.-]+`)
)

// nameData is what name and description templates can refer to.
type nameData struct {
	Prefix        string
	RoleName      string
	DisplayName   string
	EntityID      string
	MountAccessor string
}

func parseTemplate(raw string) (template.StringTemplate, error) {
	return template.NewTemplate(template.Template(raw))
}

func renderName(raw string, data nameData) (string, error) {
	t, err := parseTemplate(raw)
	if err != nil {
		return "", err
	}
	out, err := t.Generate(data)
	if err != nil {
		return "", err
	}
	out = strings.Trim(nameCleaner.ReplaceAllString(strings.ToLower(out), "-"), "-")
	if out == "" {
		return "", fmt.Errorf("name template rendered an empty name")
	}
	if len(out) > maxNameLength {
		// Cutting the end could drop the random part and make names collide.
		// A hash of the full name keeps them as distinct as they were.
		sum := sha256.Sum256([]byte(out))
		out = strings.TrimRight(out[:maxNameLength-9], "-") + "-" + hex.EncodeToString(sum[:4])
	}
	return out, nil
}

// checkNameTemplate rejects templates that cannot give every credential its
// own account name. WAL rollback finds a lost account by name, so a shared
// name could lead it to delete another lease's account.
func checkNameTemplate(raw string, data nameData) error {
	a, err := renderName(raw, data)
	if err != nil {
		return err
	}
	b, err := renderName(raw, data)
	if err != nil {
		return err
	}
	if a == b {
		return fmt.Errorf("must render a different name each time; include {{ random 8 }} or {{ uuid }}")
	}
	return nil
}

func renderDescription(raw string, data nameData) (string, error) {
	t, err := parseTemplate(raw)
	if err != nil {
		return "", err
	}
	out, err := t.Generate(data)
	if err != nil {
		return "", err
	}
	if len(out) > maxDescLength {
		out = out[:maxDescLength]
	}
	return out, nil
}
