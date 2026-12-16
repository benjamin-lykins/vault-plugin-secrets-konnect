package konnect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	retryablehttp "github.com/hashicorp/go-retryablehttp"
)

// DefaultBaseURL is the global Konnect API endpoint used by the Identity API.
const DefaultBaseURL = "https://global.api.konghq.com"

const userAgent = "vault-plugin-secrets-konnect"

// API is the subset of the Konnect Identity API the plugin uses. It is an
// interface so tests can substitute a fake.
type API interface {
	Ping(ctx context.Context) error
	CreateSystemAccount(ctx context.Context, req CreateSystemAccountRequest) (*SystemAccount, error)
	GetSystemAccount(ctx context.Context, id string) (*SystemAccount, error)
	DeleteSystemAccount(ctx context.Context, id string) error
	ListSystemAccountsByName(ctx context.Context, name string) ([]SystemAccount, error)
	AssignRole(ctx context.Context, accountID string, role RoleAssignment) (*AssignedRole, error)
	AddToTeam(ctx context.Context, teamID, accountID string) error
	CreateAccessToken(ctx context.Context, accountID string, req CreateAccessTokenRequest) (*AccessToken, error)
	DeleteAccessToken(ctx context.Context, accountID, tokenID string) error
}

// Client talks to the Konnect Identity API v3.
type Client struct {
	baseURL string
	token   string
	http    *retryablehttp.Client
}

var _ API = (*Client)(nil)

// Config configures a Client.
type Config struct {
	BaseURL    string
	Token      string
	Timeout    time.Duration
	MaxRetries int
}

// New returns a Client. Requests are retried with backoff on 429 and 5xx.
func New(cfg Config) (*Client, error) {
	if cfg.Token == "" {
		return nil, errors.New("konnect: token is required")
	}
	base := cfg.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("konnect: invalid base URL %q", base)
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	rc := retryablehttp.NewClient()
	rc.Logger = nil
	rc.RetryMax = cfg.MaxRetries
	if rc.RetryMax == 0 {
		rc.RetryMax = 4
	}
	rc.RetryWaitMin = 500 * time.Millisecond
	rc.RetryWaitMax = 10 * time.Second
	rc.HTTPClient.Timeout = timeout
	rc.CheckRetry = retryPolicy
	// Return the final response instead of a generic "giving up" error so the
	// caller sees Konnect's problem details.
	rc.ErrorHandler = retryablehttp.PassthroughErrorHandler
	return &Client{
		baseURL: strings.TrimRight(base, "/") + "/v3",
		token:   cfg.Token,
		http:    rc,
	}, nil
}

// Ping checks that the token can list system accounts.
func (c *Client) Ping(ctx context.Context) error {
	return c.do(ctx, http.MethodGet, "/system-accounts?page%5Bsize%5D=1", nil, nil)
}

func (c *Client) CreateSystemAccount(ctx context.Context, req CreateSystemAccountRequest) (*SystemAccount, error) {
	var out SystemAccount
	if err := c.do(ctx, http.MethodPost, "/system-accounts", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetSystemAccount(ctx context.Context, id string) (*SystemAccount, error) {
	var out SystemAccount
	if err := c.do(ctx, http.MethodGet, "/system-accounts/"+url.PathEscape(id), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteSystemAccount(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/system-accounts/"+url.PathEscape(id), nil, nil)
}

// ListSystemAccountsByName returns accounts whose name is exactly name. The
// Konnect filter may match more loosely, so every page is read and results
// are matched exactly here.
func (c *Client) ListSystemAccountsByName(ctx context.Context, name string) ([]SystemAccount, error) {
	const pageSize = 100
	var matches []SystemAccount
	for page := 1; page <= maxListPages; page++ {
		q := url.Values{}
		q.Set("filter[name]", name)
		q.Set("page[size]", strconv.Itoa(pageSize))
		q.Set("page[number]", strconv.Itoa(page))
		var out collection[SystemAccount]
		if err := c.do(ctx, http.MethodGet, "/system-accounts?"+q.Encode(), nil, &out); err != nil {
			return nil, err
		}
		for _, a := range out.Data {
			if a.Name == name {
				matches = append(matches, a)
			}
		}
		if len(out.Data) < pageSize {
			return matches, nil
		}
	}
	return nil, fmt.Errorf("konnect: more than %d pages of system accounts match %q", maxListPages, name)
}

const maxListPages = 50

func (c *Client) AssignRole(ctx context.Context, accountID string, role RoleAssignment) (*AssignedRole, error) {
	var out AssignedRole
	path := "/system-accounts/" + url.PathEscape(accountID) + "/assigned-roles"
	if err := c.do(ctx, http.MethodPost, path, role, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) AddToTeam(ctx context.Context, teamID, accountID string) error {
	path := "/teams/" + url.PathEscape(teamID) + "/system-accounts"
	return c.do(ctx, http.MethodPost, path, map[string]string{"id": accountID}, nil)
}

func (c *Client) CreateAccessToken(ctx context.Context, accountID string, req CreateAccessTokenRequest) (*AccessToken, error) {
	var out AccessToken
	path := "/system-accounts/" + url.PathEscape(accountID) + "/access-tokens"
	if err := c.do(ctx, http.MethodPost, path, req, &out); err != nil {
		return nil, err
	}
	if out.Token == "" {
		return nil, errors.New("konnect: create access token response did not include a token")
	}
	return &out, nil
}

func (c *Client) DeleteAccessToken(ctx context.Context, accountID, tokenID string) error {
	path := "/system-accounts/" + url.PathEscape(accountID) + "/access-tokens/" + url.PathEscape(tokenID)
	return c.do(ctx, http.MethodDelete, path, nil, nil)
}

type methodKey struct{}

// retryPolicy retries throttling for every method, but retries server errors
// and transport failures only where a repeat cannot create a duplicate: for
// GET and DELETE, or when the connection was never made. A POST whose response
// was lost may already have created a system account or token.
func retryPolicy(ctx context.Context, resp *http.Response, err error) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	method, _ := ctx.Value(methodKey{}).(string)
	idempotent := method == http.MethodGet || method == http.MethodDelete || method == http.MethodHead
	if err != nil {
		if idempotent || neverSent(err) {
			return retryablehttp.DefaultRetryPolicy(ctx, resp, err)
		}
		return false, nil
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return true, nil
	}
	if !idempotent {
		return false, nil
	}
	return retryablehttp.DefaultRetryPolicy(ctx, resp, err)
}

// neverSent reports whether err means the request could not have reached
// Konnect: the connection was refused or the host did not resolve.
func neverSent(err error) bool {
	var dnsErr *net.DNSError
	return errors.Is(err, syscall.ECONNREFUSED) || errors.As(err, &dnsErr)
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	ctx = context.WithValue(ctx, methodKey{}, method)
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("konnect: encoding request: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := retryablehttp.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return fmt.Errorf("konnect: building request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("konnect: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("konnect: reading response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return newAPIError(method, path, resp.StatusCode, raw)
	}
	if out == nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("konnect: decoding %s %s response: %w", method, path, err)
	}
	return nil
}
