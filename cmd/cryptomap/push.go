package main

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
	"strings"

	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/httpapi"
	"github.com/Parag08/cryptomap/internal/service"
)

// pushEndpoint is the URL a scan is pushed to. The token goes with the
// request, so the server must be reached over HTTPS; plain HTTP is taken
// only for this machine.
func pushEndpoint(serverURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("CRYPTOMAP_SERVER_URL %q is not the address of a server, such as https://cryptomap.example.com", serverURL)
	}
	local := u.Hostname() == "localhost"
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		local = ip.IsLoopback()
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !local) {
		return "", fmt.Errorf("CRYPTOMAP_SERVER_URL %q must use https: the API token is sent to it", serverURL)
	}
	return strings.TrimSuffix(u.String(), "/") + httpapi.PushPath, nil
}

// pushed is what the server answers to a stored scan.
type pushed struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

// pushScan sends the scan's observations to the server, which scores and
// stores them as a scan run of the token's organization.
func pushScan(ctx context.Context, cfg config.Push, res service.ScanResult) (pushed, error) {
	endpoint, err := pushEndpoint(cfg.ServerURL)
	if err != nil {
		return pushed{}, err
	}
	body, err := json.Marshal(service.NewPush(res))
	if err != nil {
		return pushed{}, fmt.Errorf("encode the scan: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return pushed{}, fmt.Errorf("--push: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.APIToken.Reveal())
	client := &http.Client{
		// A redirect is not followed: the token is for the server that was named.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return pushed{}, fmt.Errorf("--push to %s: %w", endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()
	const maxAnswer = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return pushed{}, fmt.Errorf("--push to %s: read the answer: %w", endpoint, err)
	}
	if resp.StatusCode != http.StatusCreated {
		var e struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		msg := resp.Status
		if json.Unmarshal(raw, &e) == nil && e.Error.Message != "" {
			msg += ": " + e.Error.Message
		}
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			msg += " (check CRYPTOMAP_API_TOKEN)"
		case http.StatusForbidden:
			msg += ` (the token needs the "push" scope)`
		case http.StatusRequestEntityTooLarge:
			msg += " (the scan is larger than the server's CRYPTOMAP_HTTP_MAX_PUSH_BYTES)"
		}
		return pushed{}, fmt.Errorf("--push to %s: the server answered %s", endpoint, msg)
	}
	var out pushed
	if err := json.Unmarshal(raw, &out); err != nil || out.ID == "" {
		return pushed{}, errors.New("--push: the server stored the scan but its answer was not a scan run")
	}
	return out, nil
}
