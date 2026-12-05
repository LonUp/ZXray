package profile

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxSubscriptionBytes = 2 << 20
	maxProfiles          = 10000
)

var errInvalidSubscription = errors.New("invalid subscription")

// ParseList imports newline- or whitespace-separated VLESS links and common
// base64-encoded subscription bodies. Non-VLESS entries are ignored. Any
// malformed VLESS entry rejects the whole list so callers can retain the last
// successfully imported subscription.
func ParseList(text string) ([]Profile, error) {
	return parseList(text, 0)
}

func parseList(text string, depth int) ([]Profile, error) {
	if len(text) > maxSubscriptionBytes || depth > 2 {
		return nil, errInvalidSubscription
	}
	text = strings.TrimSpace(strings.TrimPrefix(text, "\ufeff"))
	if text == "" {
		return nil, errInvalidSubscription
	}

	tokens := strings.Fields(text)
	hasVLESS := false
	for _, token := range tokens {
		if strings.HasPrefix(strings.ToLower(token), "vless:") {
			hasVLESS = true
			break
		}
	}
	if !hasVLESS {
		if decoded, ok := decodeSubscriptionBase64(text); ok && decoded != text && strings.Contains(decoded, "://") {
			return parseList(decoded, depth+1)
		}
		return nil, errInvalidSubscription
	}

	profiles := make([]Profile, 0)
	seen := make(map[string]struct{})
	for _, token := range tokens {
		if !strings.HasPrefix(strings.ToLower(token), "vless:") {
			continue
		}
		profile, err := Parse(token)
		if err != nil {
			return nil, errInvalidSubscription
		}
		if _, ok := seen[profile.URI]; ok {
			continue
		}
		seen[profile.URI] = struct{}{}
		profiles = append(profiles, profile)
		if len(profiles) > maxProfiles {
			return nil, errInvalidSubscription
		}
	}
	return profiles, nil
}

func decodeSubscriptionBase64(text string) (string, bool) {
	compact := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, text)
	if compact == "" || len(compact) > maxSubscriptionBytes*2 {
		return "", false
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, encoding := range encodings {
		decoded, err := encoding.DecodeString(compact)
		if err == nil && len(decoded) <= maxSubscriptionBytes && utf8.Valid(decoded) {
			return string(decoded), true
		}
	}
	return "", false
}

// Fetch retrieves a subscription directly over HTTPS. Environment proxy
// settings are intentionally not consulted, redirects are not followed, and
// response size and total time are bounded.
func Fetch(ctx context.Context, address string) ([]Profile, error) {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, errInvalidSubscription
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, errInvalidSubscription
	}
	transport := &http.Transport{
		Proxy:                 nil,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   20 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer transport.CloseIdleConnections()
	response, err := client.Do(request)
	if err != nil {
		return nil, errInvalidSubscription
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errInvalidSubscription
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxSubscriptionBytes+1))
	if err != nil || len(body) > maxSubscriptionBytes {
		return nil, errInvalidSubscription
	}
	return ParseList(string(body))
}
