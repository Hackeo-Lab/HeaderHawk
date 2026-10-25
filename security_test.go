package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mapResolver map[string][]netip.Addr

func (m mapResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	addresses, ok := m[host]
	if !ok {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	return addresses, nil
}

type remoteAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c remoteAddrConn) RemoteAddr() net.Addr { return c.remote }

func fakeHTTPDialer(t *testing.T, response func(*http.Request, int) string, onDial func(string)) dialContextFunc {
	t.Helper()
	var calls atomic.Int32
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if onDial != nil {
			onDial(address)
		}
		client, server := net.Pipe()
		remoteIP := net.ParseIP(host)
		wrapped := remoteAddrConn{
			Conn:   client,
			remote: &net.TCPAddr{IP: remoteIP, Port: mustPort(t, port)},
		}
		call := int(calls.Add(1) - 1)
		go func() {
			defer server.Close()
			request, readErr := http.ReadRequest(bufio.NewReader(server))
			if readErr != nil {
				return
			}
			defer request.Body.Close()
			payload := response(request, call)
			_, _ = io.WriteString(server, payload)
		}()
		return wrapped, nil
	}
}

func mustPort(t *testing.T, value string) int {
	t.Helper()
	port, err := strconv.Atoi(value)
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func TestNormalizeDomain(t *testing.T) {
	tests := []struct {
		input string
		want  string
		ok    bool
	}{
		{"Example.COM.", "example.com", true},
		{"bücher.example", "xn--bcher-kva.example", true},
		{"app.example.com", "app.example.com", true},
		{"", "", false},
		{"https://example.com", "", false},
		{"example.com/path", "", false},
		{"user@example.com", "", false},
		{"-bad.example", "", false},
		{"bad-.example", "", false},
		{"a..example", "", false},
		{"singlelabel", "", false},
		{"example.123", "", false},
		{"2130706433", "", false},
		{"0177.0.0.1", "", false},
		{"0x7f.1", "", false},
		{"127.0.0.1", "", false},
		{"example.com..", "", false},
	}
	for _, test := range tests {
		t.Run(test.input, func(t *testing.T) {
			got, err := normalizeDomain(test.input)
			if (err == nil) != test.ok || got != test.want {
				t.Fatalf("normalizeDomain(%q) = %q, %v; want %q, ok=%v", test.input, got, err, test.want, test.ok)
			}
		})
	}
}

func TestIsPermittedIP(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		{"8.8.8.8", true},
		{"1.1.1.1", true},
		{"2606:4700:4700::1111", true},
		{"::ffff:8.8.8.8", true},
		{"0.1.2.3", false},
		{"10.0.0.1", false},
		{"100.64.0.1", false},
		{"127.0.0.1", false},
		{"169.254.1.1", false},
		{"172.16.0.1", false},
		{"192.0.0.1", false},
		{"192.0.2.1", false},
		{"192.168.1.1", false},
		{"198.18.0.1", false},
		{"198.51.100.1", false},
		{"203.0.113.1", false},
		{"224.0.0.1", false},
		{"240.0.0.1", false},
		{"255.255.255.255", false},
		{"::", false},
		{"::1", false},
		{"::ffff:127.0.0.1", false},
		{"64:ff9b::808:808", false},
		{"2001:db8::1", false},
		{"2002::1", false},
		{"fc00::1", false},
		{"fe80::1", false},
		{"ff02::1", false},
		{"fe80::1%eth0", false},
	}
	for _, test := range tests {
		t.Run(test.value, func(t *testing.T) {
			address, err := netip.ParseAddr(test.value)
			if err != nil {
				t.Fatal(err)
			}
			if got := isPermittedIP(address); got != test.want {
				t.Fatalf("isPermittedIP(%s) = %v, want %v", address, got, test.want)
			}
		})
	}
}

func TestScopeBoundariesAndURLValidation(t *testing.T) {
	scope, err := newScope("example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"example.com", "a.example.com"} {
		if !scope.containsHost(host, false) {
			t.Errorf("%q should be in scope", host)
		}
	}
	for _, host := range []string{"example.com.attacker.test", "notexample.com", "attackerexample.com"} {
		if scope.containsHost(host, false) {
			t.Errorf("%q must not be in scope", host)
		}
	}
	invalid := []string{
		"https://example.com:444/", "ftp://example.com/", "https://user@example.com/",
		"https://example.com:abc/", "https://example.com.attacker.test/", "https://[::1]/",
		"https://[fe80::1%25eth0]/",
	}
	for _, raw := range invalid {
		target, parseErr := url.Parse(raw)
		if parseErr != nil {
			continue
		}
		if _, _, _, _, validateErr := scope.validateURL(target); validateErr == nil {
			t.Errorf("scope accepted %q", raw)
		}
	}
	for _, raw := range []string{"https://example.com/", "http://app.example.com/"} {
		target, _ := url.Parse(raw)
		if _, _, _, _, err := scope.validateURL(target); err != nil {
			t.Errorf("scope rejected %q: %v", raw, err)
		}
	}
	ipScope := scopePolicy{
		ipRanges: []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")},
		schemes:  map[string]bool{"https": true},
		ports:    map[string]map[uint16]bool{"https": {443: true}},
	}
	target, _ := url.Parse("https://8.8.8.8/")
	if _, _, _, _, err := ipScope.validateURL(target); err != nil {
		t.Fatalf("explicit permitted IP range was not honored: %v", err)
	}
	target, _ = url.Parse("https://8.8.4.4/")
	if _, _, _, _, err := ipScope.validateURL(target); err == nil {
		t.Fatal("IP outside configured range was accepted")
	}
}

func TestResolveValidatedFailsClosedOnMixedDNS(t *testing.T) {
	lookup := mapResolver{"example.com": {
		netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("127.0.0.1"),
	}}
	_, err := resolveValidated(context.Background(), lookup, "example.com", false)
	var scanErr *scanError
	if !errors.As(err, &scanErr) || scanErr.kind != errBlocked {
		t.Fatalf("mixed DNS answer error = %v, want blocked destination", err)
	}
}

func TestPinnedDialerUsesValidatedAddressAndRejectsPeerMismatch(t *testing.T) {
	validated := netip.MustParseAddr("8.8.8.8")
	var actual string
	scanner := newSecureScanner(nil, func(_ context.Context, _, address string) (net.Conn, error) {
		actual = address
		client, peer := net.Pipe()
		peer.Close()
		return remoteAddrConn{
			Conn:   client,
			remote: &net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 80},
		}, nil
	})
	dial := scanner.pinnedDialer("example.com", 80, []netip.Addr{validated})
	connection, err := dial(context.Background(), "tcp", "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	connection.Close()
	if actual != "8.8.8.8:80" {
		t.Fatalf("dial destination = %q, want pinned IP", actual)
	}

	malicious := newSecureScanner(nil, func(_ context.Context, _, _ string) (net.Conn, error) {
		client, peer := net.Pipe()
		peer.Close()
		return remoteAddrConn{
			Conn:   client,
			remote: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 80},
		}, nil
	})
	dial = malicious.pinnedDialer("example.com", 80, []netip.Addr{validated})
	if connection, err := dial(context.Background(), "tcp", "example.com:80"); err == nil {
		connection.Close()
		t.Fatal("accepted a peer different from the validated address")
	}
	if connection, err := dial(context.Background(), "tcp", "attacker.test:80"); err == nil {
		connection.Close()
		t.Fatal("accepted a custom dial target outside the validated authority")
	}
}

func TestDNSRebindingCannotDialProhibitedAddress(t *testing.T) {
	var dialCalls atomic.Int32
	scanner := newSecureScanner(
		mapResolver{"example.com": {netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("127.0.0.1")}},
		func(context.Context, string, string) (net.Conn, error) {
			dialCalls.Add(1)
			return nil, errors.New("must not dial")
		},
	)
	scope, _ := newScope("example.com")
	target := &url.URL{Scheme: "http", Host: "example.com"}
	_, _, _, err := scanner.request(context.Background(), scope, target)
	var scanErr *scanError
	if !errors.As(err, &scanErr) || scanErr.kind != errBlocked {
		t.Fatalf("request error = %v, want blocked destination", err)
	}
	if dialCalls.Load() != 0 {
		t.Fatal("attempted a connection after mixed public/private DNS answers")
	}
}

func TestPinnedHTTPRequestAndSafeRedirects(t *testing.T) {
	tests := []struct {
		name     string
		location string
		kind     scanErrorKind
	}{
		{"private IP", "http://127.0.0.1/", errOutOfScope},
		{"localhost", "http://localhost/", errInvalidInput},
		{"different domain", "http://attacker.test/", errOutOfScope},
		{"malformed", "http://[::1", errInvalidInput},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			lookup := mapResolver{"example.com": {netip.MustParseAddr("8.8.8.8")}}
			dial := fakeHTTPDialer(t, func(_ *http.Request, _ int) string {
				return fmt.Sprintf("HTTP/1.1 302 Found\r\nLocation: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", test.location)
			}, nil)
			scanner := newSecureScanner(lookup, dial)
			scope, _ := newScope("example.com")
			target := &url.URL{Scheme: "http", Host: "example.com"}
			_, _, _, err := scanner.request(context.Background(), scope, target)
			var scanErr *scanError
			if !errors.As(err, &scanErr) || scanErr.kind != test.kind {
				t.Fatalf("redirect error = %v, want kind %s", err, test.kind)
			}
		})
	}
}

func TestRedirectDowngradeAndLoop(t *testing.T) {
	current, _ := url.Parse("https://example.com/path")
	if _, err := resolveRedirect(current, "http://example.com/"); err == nil {
		t.Fatal("accepted HTTPS-to-HTTP downgrade")
	}

	var calls atomic.Int32
	dial := fakeHTTPDialer(t, func(_ *http.Request, call int) string {
		calls.Add(1)
		location := "/two"
		if call%2 == 1 {
			location = "/"
		}
		return fmt.Sprintf("HTTP/1.1 302 Found\r\nLocation: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", location)
	}, nil)
	scanner := newSecureScanner(mapResolver{"example.com": {netip.MustParseAddr("8.8.8.8")}}, dial)
	scope, _ := newScope("example.com")
	_, _, _, err := scanner.request(context.Background(), scope, &url.URL{Scheme: "http", Host: "example.com"})
	var scanErr *scanError
	if !errors.As(err, &scanErr) || scanErr.kind != errRedirectLimit {
		t.Fatalf("loop error = %v, want redirect limit", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("sent %d requests before detecting loop, want 2", calls.Load())
	}
}

func TestRedirectDNSIsRevalidated(t *testing.T) {
	lookup := mapResolver{
		"example.com":     {netip.MustParseAddr("8.8.8.8")},
		"app.example.com": {netip.MustParseAddr("127.0.0.1")},
	}
	dial := fakeHTTPDialer(t, func(_ *http.Request, _ int) string {
		return "HTTP/1.1 302 Found\r\nLocation: http://app.example.com/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
	}, nil)
	scanner := newSecureScanner(lookup, dial)
	scope, _ := newScope("example.com")
	_, _, _, err := scanner.request(context.Background(), scope, &url.URL{Scheme: "http", Host: "example.com"})
	var scanErr *scanError
	if !errors.As(err, &scanErr) || scanErr.kind != errBlocked {
		t.Fatalf("redirect DNS error = %v, want blocked destination", err)
	}
}

func TestResponseBodyLimit(t *testing.T) {
	if _, err := drainLimited(strings.NewReader(strings.Repeat("x", 10)), 10); err != nil {
		t.Fatalf("exact-limit body rejected: %v", err)
	}
	if _, err := drainLimited(strings.NewReader(strings.Repeat("x", 11)), 10); err == nil {
		t.Fatal("oversized body accepted")
	}
}

func TestRequestCancellation(t *testing.T) {
	scanner := newSecureScanner(mapResolver{"example.com": {netip.MustParseAddr("8.8.8.8")}},
		func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
	scope, _ := newScope("example.com")
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	_, _, _, err := scanner.request(ctx, scope, &url.URL{Scheme: "http", Host: "example.com"})
	if err == nil {
		t.Fatal("request ignored context cancellation")
	}
}

func TestPerHostRequestLimit(t *testing.T) {
	var requestCount atomic.Int32
	firstRequest := make(chan struct{}, 2)
	release := make(chan struct{})
	dial := func(ctx context.Context, _, address string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(address)
		if port == "443" {
			return nil, errors.New("no TLS listener in this test")
		}
		client, server := net.Pipe()
		wrapped := remoteAddrConn{
			Conn:   client,
			remote: &net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 80},
		}
		go func() {
			defer server.Close()
			request, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				return
			}
			request.Body.Close()
			requestCount.Add(1)
			firstRequest <- struct{}{}
			<-release
			_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		}()
		return wrapped, nil
	}
	scanner := newSecureScanner(mapResolver{"example.com": {netip.MustParseAddr("8.8.8.8")}}, dial)
	scope, _ := newScope("example.com")
	done := make(chan struct{}, 2)
	for range 2 {
		go func() {
			_, _, _, _, _ = scanner.check(context.Background(), scope, "example.com")
			done <- struct{}{}
		}()
	}
	select {
	case <-firstRequest:
	case <-time.After(time.Second):
		t.Fatal("first request did not start")
	}
	select {
	case <-firstRequest:
		t.Fatal("second request to the same host was not serialized")
	case <-time.After(50 * time.Millisecond):
	}
	release <- struct{}{}
	select {
	case <-firstRequest:
	case <-time.After(time.Second):
		t.Fatal("second request did not start after first completed")
	}
	release <- struct{}{}
	for range 2 {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("scan did not complete")
		}
	}
	if requestCount.Load() != 2 {
		t.Fatalf("completed %d HTTP requests, want 2", requestCount.Load())
	}
}

func TestGlobalConcurrentRequestLimit(t *testing.T) {
	var started atomic.Int32
	firstFour := make(chan struct{}, 5)
	release := make(chan struct{}, 5)
	dial := func(ctx context.Context, _, address string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(address)
		if port == "443" {
			return nil, errors.New("no TLS listener in this test")
		}
		client, server := net.Pipe()
		wrapped := remoteAddrConn{
			Conn:   client,
			remote: &net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 80},
		}
		go func() {
			defer server.Close()
			request, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				return
			}
			request.Body.Close()
			started.Add(1)
			firstFour <- struct{}{}
			<-release
			_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		}()
		return wrapped, nil
	}
	lookup := resolverFunc(func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	})
	scanner := newSecureScanner(lookup, dial)
	domains := []string{"one.example", "two.example", "three.example", "four.example", "five.example"}
	done := make(chan error, len(domains))
	for _, domain := range domains {
		scope, err := newScope(domain)
		if err != nil {
			t.Fatal(err)
		}
		go func(domain string, scope scopePolicy) {
			_, _, _, _, checkErr := scanner.check(context.Background(), scope, domain)
			done <- checkErr
		}(domain, scope)
	}
	for range 4 {
		select {
		case <-firstFour:
		case <-time.After(2 * time.Second):
			t.Fatal("fewer than four concurrent scans started")
		}
	}
	if got := started.Load(); got != 4 {
		t.Fatalf("started %d requests before release, want concurrency capped at four", got)
	}
	select {
	case err := <-done:
		var scanErr *scanError
		if !errors.As(err, &scanErr) || scanErr.kind != errBusy {
			t.Fatalf("fifth scan result = %v, want capacity-limit error", err)
		}
	case <-time.After(time.Second):
		t.Fatal("excess scan was not rejected while capacity was full")
	}
	for range 4 {
		release <- struct{}{}
	}
	for range 4 {
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("scan failed after releasing capacity: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("concurrent scans did not complete")
		}
	}
}

func TestHostLockTableIsCleanedUp(t *testing.T) {
	scanner := newSecureScanner(nil, nil)
	for _, host := range []string{"one.example", "two.example"} {
		release, err := scanner.acquireHost(context.Background(), host)
		if err != nil {
			t.Fatal(err)
		}
		release()
	}
	scanner.mu.Lock()
	defer scanner.mu.Unlock()
	if len(scanner.hosts) != 0 {
		t.Fatalf("host lock table retained %d unused entries", len(scanner.hosts))
	}
}

func TestConcurrentHostLockWaitCanCancel(t *testing.T) {
	scanner := newSecureScanner(nil, nil)
	release, err := scanner.acquireHost(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := scanner.acquireHost(ctx, "example.com"); err == nil {
		t.Fatal("host lock wait ignored canceled context")
	}
	release()
}

func TestHostLockAcquireIsRaceSafe(t *testing.T) {
	scanner := newSecureScanner(nil, nil)
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := scanner.acquireHost(context.Background(), "example.com")
			if err == nil {
				release()
			}
		}()
	}
	wg.Wait()
}

func TestParseRedirectLimit(t *testing.T) {
	tests := []struct {
		input string
		want  int
		ok    bool
	}{
		{"", 5, true},
		{"0", 0, true},
		{"10", 10, true},
		{"-1", 0, false},
		{"11", 0, false},
		{"many", 0, false},
	}
	for _, test := range tests {
		got, err := parseRedirectLimit(test.input)
		if (err == nil) != test.ok || got != test.want {
			t.Errorf("parseRedirectLimit(%q) = %d, %v; want %d, ok=%v", test.input, got, err, test.want, test.ok)
		}
	}

}

func TestScanHandlerRequiresAcknowledgmentAndReturnsStructuredErrors(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		statusCode int
		errorCode  string
	}{
		{"missing acknowledgment", `{"domain":"example.com","authorized":false}`, http.StatusForbidden, "authorization_acknowledgment_required"},
		{"unknown field", `{"domain":"example.com","authorized":true,"url":"http://127.0.0.1"}`, http.StatusBadRequest, "invalid_input"},
		{"multiple JSON values", `{"domain":"example.com","authorized":true} {}`, http.StatusBadRequest, "invalid_input"},
		{"malformed domain", `{"domain":"127.0.0.1","authorized":true}`, http.StatusBadRequest, "invalid_input"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			scanHandler(response, request)
			if response.Code != test.statusCode {
				t.Fatalf("status = %d, want %d; body: %s", response.Code, test.statusCode, response.Body)
			}
			var payload map[string]string
			if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
				t.Fatal(err)
			}
			if payload["code"] != test.errorCode {
				t.Fatalf("error code = %q, want %q", payload["code"], test.errorCode)
			}
		})
	}
}
