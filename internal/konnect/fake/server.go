// Package fake is an in-memory stand-in for the Konnect Identity API v3. It
// implements just the endpoints the plugin calls, for unit tests and local
// smoke tests against a real Vault or OpenBao dev server.
package fake

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/benjamin-lykins/vault-plugin-secrets-konnect/internal/konnect"
)

// Call is one request the fake received.
type Call struct {
	Method string
	Path   string
}

type bearer struct {
	accountID, tokenID string
}

type account struct {
	konnect.SystemAccount
	roles  []konnect.AssignedRole
	teams  map[string]bool
	tokens map[string]*konnect.AccessToken
}

// Server is the fake Konnect API.
type Server struct {
	mu       sync.Mutex
	accounts map[string]*account
	// bearer token -> owner (zero value for the bootstrap admin token)
	tokens map[string]bearer
	calls  []Call
	// FailOn makes the first request whose "METHOD path-prefix" matches a key
	// fail with the given status. Each entry fires once.
	FailOn map[string]int
	// FailAfter is like FailOn, but the request takes effect before the error
	// is returned, as when Konnect commits a change and the response is lost.
	FailAfter map[string]int
	// AllowDuplicateNames lets several accounts share a name, which Konnect
	// rejects today, to test code that must not assume it never happens.
	AllowDuplicateNames bool
	// MaxTokenLifetime rejects tokens that expire later than now+lifetime.
	MaxTokenLifetime time.Duration
}

// New returns a fake that accepts adminToken as a bearer token.
func New(adminToken string) *Server {
	return &Server{
		accounts:         map[string]*account{},
		tokens:           map[string]bearer{adminToken: {}},
		FailOn:           map[string]int{},
		FailAfter:        map[string]int{},
		MaxTokenLifetime: 365 * 24 * time.Hour,
	}
}

// NewTLS starts the fake on an httptest server. Call Close when done.
func NewTLS(adminToken string) (*Server, *httptest.Server) {
	s := New(adminToken)
	return s, httptest.NewServer(s)
}

// SeedAccount creates an account with a token, as if an admin had set up the
// plugin's own system account by hand. It returns the account and token ids.
func (s *Server) SeedAccount(name, secret string) (accountID, tokenID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.newAccount(name, "seeded")
	t := &konnect.AccessToken{ID: newID(), Name: name, ExpiresAt: time.Now().Add(24 * time.Hour)}
	a.tokens[t.ID] = t
	s.tokens[secret] = bearer{a.ID, t.ID}
	return a.ID, t.ID
}

// TokenCount returns the number of access tokens on an account.
func (s *Server) TokenCount(accountID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.accounts[accountID]; ok {
		return len(a.tokens)
	}
	return 0
}

// Calls returns every request received so far.
func (s *Server) Calls() []Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Call(nil), s.calls...)
}

// AccountCount returns the number of live system accounts.
func (s *Server) AccountCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.accounts)
}

// Account returns a copy of the account's state, or ok=false.
func (s *Server) Account(id string) (acct konnect.SystemAccount, roles []konnect.AssignedRole, teams []string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.accounts[id]
	if !ok {
		return acct, nil, nil, false
	}
	for t := range a.teams {
		teams = append(teams, t)
	}
	return a.SystemAccount, append([]konnect.AssignedRole(nil), a.roles...), teams, true
}

// TokenValid reports whether bearer would be accepted.
func (s *Server) TokenValid(secret string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.tokens[secret]
	return ok
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, Call{Method: r.Method, Path: r.URL.Path})

	if status, ok := takeMatch(s.FailOn, r); ok {
		problem(w, status, "injected failure")
		return
	}
	if status, ok := takeMatch(s.FailAfter, r); ok {
		s.serve(httptest.NewRecorder(), r)
		problem(w, status, "injected failure after commit")
		return
	}
	s.serve(w, r)
}

// takeMatch removes and returns the first entry whose "METHOD path-prefix"
// key matches r.
func takeMatch(m map[string]int, r *http.Request) (int, bool) {
	for key, status := range m {
		method, prefix, _ := strings.Cut(key, " ")
		if method == r.Method && strings.HasPrefix(r.URL.Path, prefix) {
			delete(m, key)
			return status, true
		}
	}
	return 0, false
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {

	secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if _, valid := s.tokens[secret]; !ok || !valid {
		problem(w, http.StatusUnauthorized, "invalid token")
		return
	}

	path, ok := strings.CutPrefix(r.URL.Path, "/v3/")
	if !ok {
		problem(w, http.StatusNotFound, "not found")
		return
	}
	seg := strings.Split(strings.Trim(path, "/"), "/")

	switch {
	case len(seg) == 1 && seg[0] == "system-accounts":
		switch r.Method {
		case http.MethodGet:
			s.listAccounts(w, r)
		case http.MethodPost:
			s.createAccount(w, r)
		default:
			problem(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case len(seg) == 2 && seg[0] == "system-accounts":
		a, found := s.accounts[seg[1]]
		if !found {
			problem(w, http.StatusNotFound, "system account not found")
			return
		}
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, a.SystemAccount)
		case http.MethodDelete:
			s.deleteAccount(a)
			w.WriteHeader(http.StatusNoContent)
		default:
			problem(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case len(seg) == 3 && seg[0] == "system-accounts" && seg[2] == "assigned-roles" && r.Method == http.MethodPost:
		a, found := s.accounts[seg[1]]
		if !found {
			problem(w, http.StatusNotFound, "system account not found")
			return
		}
		var in konnect.RoleAssignment
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.RoleName == "" || in.EntityTypeName == "" || len(in.EntityIDs) == 0 {
			problem(w, http.StatusBadRequest, "invalid role assignment")
			return
		}
		ar := konnect.AssignedRole{ID: newID(), RoleName: in.RoleName, EntityIDs: in.EntityIDs, EntityTypeName: in.EntityTypeName, EntityRegion: in.EntityRegion}
		a.roles = append(a.roles, ar)
		writeJSON(w, http.StatusCreated, ar)
	case len(seg) == 3 && seg[0] == "system-accounts" && seg[2] == "access-tokens" && r.Method == http.MethodPost:
		a, found := s.accounts[seg[1]]
		if !found {
			problem(w, http.StatusNotFound, "system account not found")
			return
		}
		var in konnect.CreateAccessTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Name == "" || in.ExpiresAt.IsZero() {
			problem(w, http.StatusBadRequest, "invalid access token request")
			return
		}
		if in.ExpiresAt.After(time.Now().Add(s.MaxTokenLifetime)) {
			problem(w, http.StatusBadRequest, "expires_at exceeds maximum lifetime")
			return
		}
		now := time.Now().UTC()
		t := &konnect.AccessToken{ID: newID(), Name: in.Name, CreatedAt: now, UpdatedAt: now, ExpiresAt: in.ExpiresAt}
		a.tokens[t.ID] = t
		spat := "spat_" + randHex(24)
		s.tokens[spat] = bearer{a.ID, t.ID}
		out := *t
		out.Token = spat
		writeJSON(w, http.StatusCreated, out)
	case len(seg) == 4 && seg[0] == "system-accounts" && seg[2] == "access-tokens" && r.Method == http.MethodDelete:
		a, found := s.accounts[seg[1]]
		if !found {
			problem(w, http.StatusNotFound, "system account not found")
			return
		}
		if _, found := a.tokens[seg[3]]; !found {
			problem(w, http.StatusNotFound, "access token not found")
			return
		}
		delete(a.tokens, seg[3])
		s.revokeBearers(func(b bearer) bool { return b.tokenID == seg[3] })
		w.WriteHeader(http.StatusNoContent)
	case len(seg) == 3 && seg[0] == "teams" && seg[2] == "system-accounts" && r.Method == http.MethodPost:
		var in struct {
			ID string `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		a, found := s.accounts[in.ID]
		if !found {
			problem(w, http.StatusNotFound, "system account not found")
			return
		}
		if a.teams[seg[1]] {
			problem(w, http.StatusConflict, "already a member")
			return
		}
		a.teams[seg[1]] = true
		w.WriteHeader(http.StatusCreated)
	default:
		problem(w, http.StatusNotFound, "not found")
	}
}

// listAccounts filters by substring, like a loose server-side filter, and
// pages in a stable order.
func (s *Server) listAccounts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	name := q.Get("filter[name]")
	all := []konnect.SystemAccount{}
	for _, a := range s.accounts {
		if strings.Contains(a.Name, name) {
			all = append(all, a.SystemAccount)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Name < all[j].Name })
	size, _ := strconv.Atoi(q.Get("page[size]"))
	if size <= 0 {
		size = 10
	}
	number, _ := strconv.Atoi(q.Get("page[number]"))
	if number <= 0 {
		number = 1
	}
	start := min((number-1)*size, len(all))
	end := min(start+size, len(all))
	writeJSON(w, http.StatusOK, map[string]any{
		"meta": map[string]any{"page": map[string]int{"number": number, "size": size, "total": len(all)}},
		"data": all[start:end],
	})
}

func (s *Server) createAccount(w http.ResponseWriter, r *http.Request) {
	var in konnect.CreateSystemAccountRequest
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Name == "" {
		problem(w, http.StatusBadRequest, "name is required")
		return
	}
	for _, a := range s.accounts {
		if a.Name == in.Name && !s.AllowDuplicateNames {
			problem(w, http.StatusConflict, "system account name already exists")
			return
		}
	}
	a := s.newAccount(in.Name, in.Description)
	writeJSON(w, http.StatusCreated, a.SystemAccount)
}

func (s *Server) newAccount(name, desc string) *account {
	now := time.Now().UTC()
	a := &account{
		SystemAccount: konnect.SystemAccount{ID: newID(), Name: name, Description: desc, CreatedAt: now, UpdatedAt: now},
		teams:         map[string]bool{},
		tokens:        map[string]*konnect.AccessToken{},
	}
	s.accounts[a.ID] = a
	return a
}

func (s *Server) deleteAccount(a *account) {
	delete(s.accounts, a.ID)
	s.revokeBearers(func(b bearer) bool { return b.accountID == a.ID })
}

// revokeBearers stops accepting bearer tokens that match. The bootstrap admin
// token has no owner and is never revoked.
func (s *Server) revokeBearers(match func(bearer) bool) {
	for secret, b := range s.tokens {
		if b.accountID != "" && match(b) {
			delete(s.tokens, secret)
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func problem(w http.ResponseWriter, status int, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": status, "title": http.StatusText(status), "detail": detail})
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
