// Package adguard reads AdGuard Home's query log and filter lists.
// Tested against AdGuard Home v1.0.2.
package adguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Client is a read-only AdGuard Home API client using HTTP basic auth.
type Client struct {
	base       string
	user, pass string
	http       *http.Client

	mu        sync.Mutex
	lists     map[int64]string
	listsTime time.Time
}

// New returns a client for an AdGuard Home web address such as http://10.0.1.2.
func New(base, user, pass string) *Client {
	return &Client{base: strings.TrimRight(base, "/"), user: user, pass: pass,
		http: &http.Client{Timeout: 15 * time.Second}}
}

// Entry is one query log entry.
type Entry struct {
	Time     time.Time
	Client   string
	Name     string // lowercased, no trailing dot
	Type     string
	Reason   string
	Rules    []Rule
	Service  string // blocked service name, for FilteredBlockedService
	Cached   bool
	Upstream string
	Status   string
	Answers  []string
}

// Rule is a filtering rule that matched.
type Rule struct {
	ListID int64
	Text   string
}

// Blocked reports whether AdGuard blocked the query, as opposed to allowing
// or rewriting it (safe search rewrites are not blocks).
func (e Entry) Blocked() bool {
	switch e.Reason {
	case "FilteredBlackList", "FilteredSafeBrowsing", "FilteredParental", "FilteredBlockedService", "FilteredInvalid":
		return true
	}
	return false
}

// reasonText puts AdGuard's reason codes into plain words.
var reasonText = map[string]string{
	"NotFilteredNotFound":    "allowed, no rule matched",
	"NotFilteredWhiteList":   "allowed by an allowlist rule",
	"NotFilteredError":       "allowed, AdGuard couldn't check its filters",
	"FilteredBlackList":      "blocked by a filter rule",
	"FilteredSafeBrowsing":   "blocked by Safe Browsing",
	"FilteredParental":       "blocked by parental control",
	"FilteredInvalid":        "blocked as an invalid request",
	"FilteredSafeSearch":     "rewritten by Safe Search",
	"FilteredBlockedService": "blocked service",
	"Rewrite":                "answered by a DNS rewrite",
	"RewriteRule":            "answered by a DNS rewrite rule",
	"RewriteEtcHosts":        "answered from a hosts file",
}

// ReasonText describes an AdGuard reason code in plain words, or returns
// the code itself when it isn't one remora knows.
func ReasonText(reason string) string {
	if t, ok := reasonText[reason]; ok {
		return t
	}
	return reason
}

func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.user, c.pass)
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return fmt.Errorf("adguard %s: %w (nothing is listening there; REMORA_ADGUARD_URL must include the port you use to open AdGuard's web UI, e.g. http://192.168.1.2:3000)", path, err)
		}
		return fmt.Errorf("adguard %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("adguard %s: %s (check REMORA_ADGUARD_USERNAME and REMORA_ADGUARD_PASSWORD)", path, resp.Status)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("adguard %s: %s: %s", path, resp.Status, strings.TrimSpace(string(b)))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

type rawEntry struct {
	Time     string `json:"time"`
	Client   string `json:"client"`
	Question struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"question"`
	Reason string `json:"reason"`
	Rules  []struct {
		FilterListID int64  `json:"filter_list_id"`
		Text         string `json:"text"`
	} `json:"rules"`
	ServiceName string `json:"service_name"`
	Cached      bool   `json:"cached"`
	Upstream    string `json:"upstream"`
	Status      string `json:"status"`
	Answer      []struct {
		Type  string `json:"type"`
		Value any    `json:"value"`
	} `json:"answer"`
}

// Page fetches up to limit entries, newest first, older than olderThan
// (zero for the newest).
func (c *Client) Page(ctx context.Context, olderThan time.Time, limit int) ([]Entry, error) {
	q := url.Values{"limit": {strconv.Itoa(limit)}}
	if !olderThan.IsZero() {
		q.Set("older_than", olderThan.UTC().Format(time.RFC3339Nano))
	}
	var resp struct {
		Data []rawEntry `json:"data"`
	}
	if err := c.get(ctx, "/control/querylog", q, &resp); err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(resp.Data))
	for _, r := range resp.Data {
		t, err := time.Parse(time.RFC3339Nano, r.Time)
		if err != nil {
			continue
		}
		e := Entry{
			Time: t, Client: r.Client,
			Name:   strings.ToLower(strings.TrimSuffix(r.Question.Name, ".")),
			Type:   r.Question.Type,
			Reason: r.Reason, Service: r.ServiceName, Cached: r.Cached,
			Upstream: r.Upstream, Status: r.Status,
		}
		for _, rule := range r.Rules {
			e.Rules = append(e.Rules, Rule{ListID: rule.FilterListID, Text: rule.Text})
		}
		for _, a := range r.Answer {
			if s, ok := a.Value.(string); ok {
				e.Answers = append(e.Answers, s)
			}
		}
		out = append(out, e)
	}
	return out, nil
}

// Since returns entries strictly newer than after, oldest first. It pages
// back through the log until it reaches after or maxEntries.
func (c *Client) Since(ctx context.Context, after time.Time, maxEntries int) ([]Entry, error) {
	const pageSize = 500
	var collected []Entry
	var older time.Time
	for len(collected) < maxEntries {
		page, err := c.Page(ctx, older, pageSize)
		if err != nil {
			return nil, err
		}
		done := len(page) < pageSize
		for _, e := range page {
			if !e.Time.After(after) {
				done = true
				break
			}
			collected = append(collected, e)
		}
		if done || len(page) == 0 {
			break
		}
		older = page[len(page)-1].Time
	}
	// Reverse to oldest first.
	for i, j := 0, len(collected)-1; i < j; i, j = i+1, j-1 {
		collected[i], collected[j] = collected[j], collected[i]
	}
	return collected, nil
}

// ListName returns a filter list's name. ID 0 is the custom rules list.
// Names are refreshed every 10 minutes.
func (c *Client) ListName(ctx context.Context, id int64) string {
	if id == 0 {
		return "Custom filtering rules"
	}
	c.mu.Lock()
	stale := c.lists == nil || time.Since(c.listsTime) > 10*time.Minute
	c.mu.Unlock()
	if stale {
		c.refreshLists(ctx)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if n, ok := c.lists[id]; ok {
		return n
	}
	return "list " + strconv.FormatInt(id, 10)
}

func (c *Client) refreshLists(ctx context.Context) {
	var resp struct {
		Filters []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"filters"`
		WhitelistFilters []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"whitelist_filters"`
	}
	lists := map[int64]string{}
	if err := c.get(ctx, "/control/filtering/status", nil, &resp); err == nil {
		for _, f := range resp.Filters {
			lists[f.ID] = f.Name
		}
		for _, f := range resp.WhitelistFilters {
			lists[f.ID] = f.Name
		}
	}
	c.mu.Lock()
	c.lists, c.listsTime = lists, time.Now()
	c.mu.Unlock()
}

// Version checks connectivity and credentials and returns the server version.
func (c *Client) Version(ctx context.Context) (string, error) {
	var resp struct {
		Version string `json:"version"`
	}
	if err := c.get(ctx, "/control/status", nil, &resp); err != nil {
		return "", err
	}
	return resp.Version, nil
}
