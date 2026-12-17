package mihomo

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/hdwy001/autoroute-openclash/internal/policy"
)

type Client struct {
	baseURL    string
	secret     string
	httpClient *http.Client
}

func NewClient(baseURL, secret string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		secret:  secret,
		httpClient: &http.Client{
			Timeout: timeout,
		},
	}
}

type VersionInfo struct {
	Version string `json:"version"`
	Meta    bool   `json:"meta"`
}

type ProxyInfo struct {
	Name string   `json:"name"`
	Type string   `json:"type"`
	Now  string   `json:"now"`
	All  []string `json:"all"`
}

type ProxiesResponse struct {
	Proxies map[string]ProxyInfo `json:"proxies"`
}

type RulesResponse struct {
	Rules []policy.RuleEntry `json:"rules"`
}

type RuleProviderInfo struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	VehicleType string `json:"vehicleType"`
	Behavior    string `json:"behavior"`
	RuleCount   int    `json:"ruleCount"`
	UpdatedAt   string `json:"updatedAt"`
}

type RuleProvidersResponse struct {
	Providers map[string]RuleProviderInfo `json:"providers"`
}

type ConnectionMetadata struct {
	Network         string `json:"network"`
	Type            string `json:"type"`
	Host            string `json:"host"`
	DestinationIP   string `json:"destinationIP"`
	DestinationPort string `json:"destinationPort"`
	InboundName     string `json:"inboundName"`
	DNSMode         string `json:"dnsMode"`
}

type Connection struct {
	ID          string             `json:"id"`
	Metadata    ConnectionMetadata `json:"metadata"`
	Chains      []string           `json:"chains"`
	Rule        string             `json:"rule"`
	RulePayload string             `json:"rulePayload"`
}

type ConnectionsResponse struct {
	Connections []Connection `json:"connections"`
}

func (c *Client) doRequest(ctx context.Context, method, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, nil)
	if err != nil {
		return nil, err
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		// Never leak secret in error text
		return nil, fmt.Errorf("mihomo controller %s %s failed: %w", method, path, err)
	}
	return resp, nil
}

func (c *Client) GetVersion(ctx context.Context) (VersionInfo, error) {
	var out VersionInfo
	if err := c.getJSON(ctx, "/version", &out); err != nil {
		return out, err
	}
	return out, nil
}

func (c *Client) GetProxies(ctx context.Context) (map[string]ProxyInfo, error) {
	var resp ProxiesResponse
	if err := c.getJSON(ctx, "/proxies", &resp); err != nil {
		return nil, err
	}
	return resp.Proxies, nil
}

func (c *Client) GetRules(ctx context.Context) ([]policy.RuleEntry, error) {
	var resp RulesResponse
	if err := c.getJSON(ctx, "/rules", &resp); err != nil {
		return nil, err
	}
	return resp.Rules, nil
}

func (c *Client) GetRuleProviders(ctx context.Context) (map[string]RuleProviderInfo, error) {
	var resp RuleProvidersResponse
	if err := c.getJSON(ctx, "/providers/rules", &resp); err != nil {
		return nil, err
	}
	return resp.Providers, nil
}

func (c *Client) RefreshRuleProvider(ctx context.Context, name string) error {
	path := "/providers/rules/" + url.PathEscape(name)
	resp, err := c.doRequest(ctx, http.MethodPut, path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("PUT %s returned HTTP %d", path, resp.StatusCode)
	}
	return nil
}

func (c *Client) GetConnections(ctx context.Context) ([]Connection, error) {
	var resp ConnectionsResponse
	if err := c.getJSON(ctx, "/connections", &resp); err != nil {
		return nil, err
	}
	return resp.Connections, nil
}

// StreamLogs connects to Mihomo GET /logs?level=info (never forces debug) with bounded line size (§3.1).
func (c *Client) StreamLogs(ctx context.Context, level string, maxLineBytes int, onLine func(payload string)) error {
	if level == "" {
		level = "info"
	}
	if maxLineBytes <= 0 {
		maxLineBytes = 4096
	}
	streamClient := &http.Client{Timeout: 0}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/logs?level="+url.QueryEscape(level), nil)
	if err != nil {
		return err
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := streamClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET /logs returned HTTP %d", resp.StatusCode)
	}
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 1024), maxLineBytes)
	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			onLine(scanner.Text())
		}
	}
	return scanner.Err()
}

func (c *Client) getJSON(ctx context.Context, path string, dst any) error {
	resp, err := c.doRequest(ctx, http.MethodGet, path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s returned HTTP %d", path, resp.StatusCode)
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024))
	return dec.Decode(dst)
}

// GroupResolution represents the resolved exit chain of a Mihomo proxy group.
type GroupResolution struct {
	Chain        []string
	TerminalName string
	TerminalType string
	ValidProxy   bool
	RejectReason string
}

// ResolveGroupChain recursively follows nested proxy groups (`now`) and rejects DIRECT/REJECT/PASS/loops (§5.2).
func ResolveGroupChain(proxies map[string]ProxyInfo, groupName string) (GroupResolution, error) {
	if len(proxies) == 0 {
		return GroupResolution{}, errors.New("empty proxy map")
	}
	visited := make(map[string]bool)
	curr := groupName
	var chain []string

	for depth := 0; depth < 16; depth++ {
		if visited[curr] {
			return GroupResolution{
				Chain:        chain,
				ValidProxy:   false,
				RejectReason: fmt.Sprintf("cycle detected at group %q", curr),
			}, nil
		}
		visited[curr] = true
		chain = append(chain, curr)

		upper := strings.ToUpper(curr)
		if upper == "DIRECT" || upper == "REJECT" || upper == "REJECT-DROP" || upper == "PASS" {
			return GroupResolution{
				Chain:        chain,
				TerminalName: curr,
				TerminalType: upper,
				ValidProxy:   false,
				RejectReason: fmt.Sprintf("proxy group %q resolves to non-proxy built-in %q", groupName, curr),
			}, nil
		}

		info, ok := proxies[curr]
		if !ok {
			return GroupResolution{
				Chain:        chain,
				ValidProxy:   false,
				RejectReason: fmt.Sprintf("group or node %q not found in Mihomo /proxies", curr),
			}, nil
		}

		if info.Now != "" {
			curr = info.Now
			continue
		}

		tUpper := strings.ToUpper(info.Type)
		if tUpper == "DIRECT" || tUpper == "REJECT" || tUpper == "REJECTDROP" || tUpper == "COMPATIBLE" || tUpper == "PASS" {
			return GroupResolution{
				Chain:        chain,
				TerminalName: info.Name,
				TerminalType: info.Type,
				ValidProxy:   false,
				RejectReason: fmt.Sprintf("terminal node %q has non-proxy type %q", info.Name, info.Type),
			}, nil
		}

		return GroupResolution{
			Chain:        chain,
			TerminalName: info.Name,
			TerminalType: info.Type,
			ValidProxy:   true,
		}, nil
	}

	return GroupResolution{
		Chain:        chain,
		ValidProxy:   false,
		RejectReason: "group nesting depth exceeded limit",
	}, nil
}
