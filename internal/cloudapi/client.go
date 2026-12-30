package cloudapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultBaseURL          = "https://api.tailscale.com"
	defaultTailnet          = "-"
	defaultTimeout          = 10 * time.Second
	defaultCacheTTL         = 30 * time.Second
	defaultMaxResponseBytes = 8 << 20 // 8 MiB
	tokenExpiryBuffer       = 60 * time.Second
	maxCacheEntries         = 128
)

var (
	// ErrNotConfigured is returned when neither OAuth credentials nor an API key are set.
	ErrNotConfigured = errors.New("cloudapi: credentials not configured")
	// ErrResponseTooLarge is returned when an API response exceeds MaxResponseBytes.
	ErrResponseTooLarge = errors.New("cloudapi: response exceeded size limit")
)

type cacheEntry[T any] struct {
	value     T
	expiresAt time.Time
}

type flightCall[T any] struct {
	done chan struct{}
	val  T
	err  error
}

type singleFlight[T any] struct {
	mu    sync.Mutex
	calls map[string]*flightCall[T]
}

func (sf *singleFlight[T]) do(ctx context.Context, key string, fn func() (T, error)) (T, error) {
	sf.mu.Lock()
	if sf.calls == nil {
		sf.calls = make(map[string]*flightCall[T])
	}
	if call, ok := sf.calls[key]; ok {
		sf.mu.Unlock()
		select {
		case <-call.done:
			return call.val, call.err
		case <-ctx.Done():
			var zero T
			return zero, ctx.Err()
		}
	}
	call := &flightCall[T]{done: make(chan struct{})}
	sf.calls[key] = call
	sf.mu.Unlock()

	go func() {
		defer func() {
			sf.mu.Lock()
			delete(sf.calls, key)
			close(call.done)
			sf.mu.Unlock()
		}()
		call.val, call.err = fn()
	}()

	select {
	case <-call.done:
		return call.val, call.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

// Client is a concurrency-safe, strictly read-only Tailscale Cloud API client
// with bounded timeouts, response size limits, TTL caching, and single-flight
// coalescing.
type Client struct {
	baseURL          string
	tailnet          string
	oauthClientID    string
	oauthSecret      string
	apiKey           string
	timeout          time.Duration
	cacheTTL         time.Duration
	maxResponseBytes int64
	httpClient       *http.Client
	now              func() time.Time

	tokenMu     sync.Mutex
	cachedToken string
	tokenExpiry time.Time

	cacheMu       sync.RWMutex
	devicesCache  *cacheEntry[[]Device]
	aclCache      *cacheEntry[string]
	servicesCache *cacheEntry[[]Service]
	previewCache  map[string]cacheEntry[*ACLPreviewResult]

	devicesFlight  singleFlight[[]Device]
	aclFlight      singleFlight[string]
	servicesFlight singleFlight[[]Service]
	previewFlight  singleFlight[*ACLPreviewResult]
	tokenFlight    singleFlight[string]
}

// New constructs a read-only Tailscale Cloud API client.
func New(opts Options) *Client {
	baseURL := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	tailnet := strings.TrimSpace(opts.Tailnet)
	if tailnet == "" {
		tailnet = defaultTailnet
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	cacheTTL := opts.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = defaultCacheTTL
	}
	maxBytes := opts.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxResponseBytes
	}

	return &Client{
		baseURL:          baseURL,
		tailnet:          tailnet,
		oauthClientID:    strings.TrimSpace(opts.OAuthClientID),
		oauthSecret:      strings.TrimSpace(opts.OAuthClientSecret),
		apiKey:           strings.TrimSpace(opts.APIKey),
		timeout:          timeout,
		cacheTTL:         cacheTTL,
		maxResponseBytes: maxBytes,
		httpClient: &http.Client{
			Timeout: timeout,
		},
		now:          time.Now,
		previewCache: make(map[string]cacheEntry[*ACLPreviewResult]),
	}
}

// Configured reports whether OAuth client credentials or an API key are present.
func (c *Client) Configured() bool {
	return (c.oauthClientID != "" && c.oauthSecret != "") || c.apiKey != ""
}

// Tailnet returns the configured tailnet identifier.
func (c *Client) Tailnet() string {
	return c.tailnet
}

// InvalidateCache clears all cached API responses (preserving valid OAuth tokens).
func (c *Client) InvalidateCache() {
	c.cacheMu.Lock()
	c.devicesCache = nil
	c.aclCache = nil
	c.servicesCache = nil
	c.previewCache = make(map[string]cacheEntry[*ACLPreviewResult])
	c.cacheMu.Unlock()
}

// ListDevices calls GET /api/v2/tailnet/{tailnet}/devices?fields=all.
func (c *Client) ListDevices(ctx context.Context) ([]Device, error) {
	if !c.Configured() {
		return nil, ErrNotConfigured
	}
	now := c.now()
	c.cacheMu.RLock()
	if c.devicesCache != nil && now.Before(c.devicesCache.expiresAt) {
		out := append([]Device(nil), c.devicesCache.value...)
		c.cacheMu.RUnlock()
		return out, nil
	}
	c.cacheMu.RUnlock()

	return c.devicesFlight.do(ctx, "devices", func() ([]Device, error) {
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.timeout)
		defer cancel()

		endpoint := fmt.Sprintf("%s/api/v2/tailnet/%s/devices?fields=all", c.baseURL, url.PathEscape(c.tailnet))
		body, err := c.doAuthed(fetchCtx, http.MethodGet, endpoint, "application/json", "", nil)
		if err != nil {
			return nil, err
		}
		var env struct {
			Devices []Device `json:"devices"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			return nil, fmt.Errorf("cloudapi: decode devices: %w", err)
		}
		devices := env.Devices
		if devices == nil {
			devices = []Device{}
		}
		c.cacheMu.Lock()
		c.devicesCache = &cacheEntry[[]Device]{
			value:     append([]Device(nil), devices...),
			expiresAt: c.now().Add(c.cacheTTL),
		}
		c.cacheMu.Unlock()
		return devices, nil
	})
}

// GetACL calls GET /api/v2/tailnet/{tailnet}/acl and returns raw HuJSON/JSON.
func (c *Client) GetACL(ctx context.Context) (string, error) {
	if !c.Configured() {
		return "", ErrNotConfigured
	}
	now := c.now()
	c.cacheMu.RLock()
	if c.aclCache != nil && now.Before(c.aclCache.expiresAt) {
		val := c.aclCache.value
		c.cacheMu.RUnlock()
		return val, nil
	}
	c.cacheMu.RUnlock()

	return c.aclFlight.do(ctx, "acl", func() (string, error) {
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.timeout)
		defer cancel()

		endpoint := fmt.Sprintf("%s/api/v2/tailnet/%s/acl", c.baseURL, url.PathEscape(c.tailnet))
		body, err := c.doAuthed(fetchCtx, http.MethodGet, endpoint, "application/hujson, application/json", "", nil)
		if err != nil {
			return "", err
		}
		raw := string(body)
		c.cacheMu.Lock()
		c.aclCache = &cacheEntry[string]{
			value:     raw,
			expiresAt: c.now().Add(c.cacheTTL),
		}
		c.cacheMu.Unlock()
		return raw, nil
	})
}

// ListServices calls GET /api/v2/tailnet/{tailnet}/services.
func (c *Client) ListServices(ctx context.Context) ([]Service, error) {
	if !c.Configured() {
		return nil, ErrNotConfigured
	}
	now := c.now()
	c.cacheMu.RLock()
	if c.servicesCache != nil && now.Before(c.servicesCache.expiresAt) {
		out := append([]Service(nil), c.servicesCache.value...)
		c.cacheMu.RUnlock()
		return out, nil
	}
	c.cacheMu.RUnlock()

	return c.servicesFlight.do(ctx, "services", func() ([]Service, error) {
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.timeout)
		defer cancel()

		endpoint := fmt.Sprintf("%s/api/v2/tailnet/%s/services", c.baseURL, url.PathEscape(c.tailnet))
		body, err := c.doAuthed(fetchCtx, http.MethodGet, endpoint, "application/json", "", nil)
		if err != nil {
			return nil, err
		}
		var env struct {
			VIPServices []Service `json:"vipServices"`
			Services    []Service `json:"services"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			return nil, fmt.Errorf("cloudapi: decode services: %w", err)
		}
		services := env.VIPServices
		if len(services) == 0 {
			services = env.Services
		}
		if services == nil {
			services = []Service{}
		}
		c.cacheMu.Lock()
		c.servicesCache = &cacheEntry[[]Service]{
			value:     append([]Service(nil), services...),
			expiresAt: c.now().Add(c.cacheTTL),
		}
		c.cacheMu.Unlock()
		return services, nil
	})
}

// PreviewACL calls the read-only POST /api/v2/tailnet/{tailnet}/acl/preview endpoint
// to evaluate how Tailscale's control plane compiles a HuJSON policy for a user or ip:port.
func (c *Client) PreviewACL(ctx context.Context, policyHuJSON string, previewType PreviewType, previewFor string) (*ACLPreviewResult, error) {
	if !c.Configured() {
		return nil, ErrNotConfigured
	}
	target := strings.TrimSpace(previewFor)
	if target == "" {
		return nil, errors.New("cloudapi: previewFor is required")
	}
	if previewType != PreviewTypeUser && previewType != PreviewTypeIPPort {
		return nil, fmt.Errorf("cloudapi: unsupported preview type %q", previewType)
	}

	keyHash := sha256.Sum256([]byte(string(previewType) + "\x00" + target + "\x00" + policyHuJSON))
	key := hex.EncodeToString(keyHash[:])

	now := c.now()
	c.cacheMu.RLock()
	if entry, ok := c.previewCache[key]; ok && now.Before(entry.expiresAt) {
		val := clonePreviewResult(entry.value)
		c.cacheMu.RUnlock()
		return val, nil
	}
	c.cacheMu.RUnlock()

	return c.previewFlight.do(ctx, key, func() (*ACLPreviewResult, error) {
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.timeout)
		defer cancel()

		q := url.Values{}
		q.Set("type", string(previewType))
		q.Set("previewFor", target)
		endpoint := fmt.Sprintf("%s/api/v2/tailnet/%s/acl/preview?%s", c.baseURL, url.PathEscape(c.tailnet), q.Encode())
		body, err := c.doAuthed(fetchCtx, http.MethodPost, endpoint, "application/json", "application/hujson", []byte(policyHuJSON))
		if err != nil {
			return nil, err
		}
		var res ACLPreviewResult
		if err := json.Unmarshal(body, &res); err != nil {
			return nil, fmt.Errorf("cloudapi: decode acl preview: %w", err)
		}
		if res.Matches == nil {
			res.Matches = []ACLPreviewMatch{}
		}

		c.cacheMu.Lock()
		if len(c.previewCache) >= maxCacheEntries {
			c.prunePreviewCacheLocked(c.now())
		}
		c.previewCache[key] = cacheEntry[*ACLPreviewResult]{
			value:     clonePreviewResult(&res),
			expiresAt: c.now().Add(c.cacheTTL),
		}
		c.cacheMu.Unlock()
		return &res, nil
	})
}

func (c *Client) prunePreviewCacheLocked(now time.Time) {
	for k, v := range c.previewCache {
		if !now.Before(v.expiresAt) {
			delete(c.previewCache, k)
		}
	}
	for k := range c.previewCache {
		if len(c.previewCache) < maxCacheEntries {
			break
		}
		delete(c.previewCache, k)
	}
}

func clonePreviewResult(in *ACLPreviewResult) *ACLPreviewResult {
	if in == nil {
		return nil
	}
	out := &ACLPreviewResult{
		Type:       in.Type,
		PreviewFor: in.PreviewFor,
		Matches:    make([]ACLPreviewMatch, len(in.Matches)),
	}
	for i, m := range in.Matches {
		out.Matches[i] = ACLPreviewMatch{
			Users:      append([]string(nil), m.Users...),
			Ports:      append([]string(nil), m.Ports...),
			LineNumber: m.LineNumber,
		}
	}
	if len(in.Postures) > 0 {
		out.Postures = make(map[string][]string, len(in.Postures))
		for k, v := range in.Postures {
			out.Postures[k] = append([]string(nil), v...)
		}
	}
	return out
}

func (c *Client) bearerToken(ctx context.Context) (string, error) {
	// Prefer OAuth client credentials when both are configured.
	if c.oauthClientID != "" && c.oauthSecret != "" {
		now := c.now()
		c.tokenMu.Lock()
		if c.cachedToken != "" && now.Before(c.tokenExpiry) {
			tok := c.cachedToken
			c.tokenMu.Unlock()
			return tok, nil
		}
		c.tokenMu.Unlock()

		return c.tokenFlight.do(ctx, "oauth-token", func() (string, error) {
			fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.timeout)
			defer cancel()

			form := url.Values{}
			form.Set("client_id", c.oauthClientID)
			form.Set("client_secret", c.oauthSecret)
			form.Set("grant_type", "client_credentials")

			req, err := http.NewRequestWithContext(fetchCtx, http.MethodPost, c.baseURL+"/api/v2/oauth/token", strings.NewReader(form.Encode()))
			if err != nil {
				return "", errors.New("cloudapi: failed to build oauth token request")
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Accept", "application/json")

			resp, err := c.httpClient.Do(req)
			if err != nil {
				return "", errors.New("cloudapi: oauth token request failed")
			}
			defer resp.Body.Close()

			body, err := c.readCapped(resp.Body)
			if err != nil {
				return "", err
			}
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return "", fmt.Errorf("cloudapi: oauth token returned HTTP %d", resp.StatusCode)
			}

			var tokResp struct {
				AccessToken string `json:"access_token"`
				ExpiresIn   int64  `json:"expires_in"`
			}
			if err := json.Unmarshal(body, &tokResp); err != nil {
				return "", errors.New("cloudapi: failed to decode oauth token response")
			}
			if tokResp.AccessToken == "" {
				return "", errors.New("cloudapi: oauth token response missing access_token")
			}

			ttl := time.Duration(tokResp.ExpiresIn) * time.Second
			if ttl > tokenExpiryBuffer {
				ttl -= tokenExpiryBuffer
			} else if ttl > 0 {
				ttl /= 2
			} else {
				ttl = 5 * time.Minute
			}

			c.tokenMu.Lock()
			c.cachedToken = tokResp.AccessToken
			c.tokenExpiry = c.now().Add(ttl)
			c.tokenMu.Unlock()
			return tokResp.AccessToken, nil
		})
	}

	if c.apiKey != "" {
		return c.apiKey, nil
	}
	return "", ErrNotConfigured
}

func (c *Client) doAuthed(ctx context.Context, method, endpoint, accept, contentType string, reqBody []byte) ([]byte, error) {
	token, err := c.bearerToken(ctx)
	if err != nil {
		return nil, err
	}

	var reader io.Reader
	if reqBody != nil {
		reader = bytes.NewReader(reqBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, fmt.Errorf("cloudapi: build %s request: %w", method, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, c.sanitizeError(fmt.Errorf("cloudapi: %s request failed: %w", method, err), token)
	}
	defer resp.Body.Close()

	body, err := c.readCapped(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("cloudapi: %s %s returned HTTP %d", method, stripQuery(endpoint), resp.StatusCode)
	}
	return body, nil
}

func (c *Client) readCapped(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, c.maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("cloudapi: read response: %w", err)
	}
	if int64(len(data)) > c.maxResponseBytes {
		return nil, ErrResponseTooLarge
	}
	return data, nil
}

func (c *Client) sanitizeError(err error, token string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, secret := range []string{token, c.apiKey, c.oauthSecret} {
		if secret != "" {
			msg = strings.ReplaceAll(msg, secret, "[redacted]")
		}
	}
	return errors.New(msg)
}

func stripQuery(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "endpoint"
	}
	return u.Path
}
