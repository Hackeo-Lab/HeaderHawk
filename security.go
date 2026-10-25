package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
)

type resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

type resolverFunc func(context.Context, string, string) ([]netip.Addr, error)

func (f resolverFunc) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}

type dialContextFunc func(context.Context, string, string) (net.Conn, error)

type scanErrorKind string

const (
	errInvalidInput  scanErrorKind = "invalid_input"
	errOutOfScope    scanErrorKind = "out_of_scope"
	errDNS           scanErrorKind = "dns_failure"
	errBlocked       scanErrorKind = "blocked_destination"
	errTimeout       scanErrorKind = "timeout"
	errBusy          scanErrorKind = "capacity_limit"
	errRequest       scanErrorKind = "request_failure"
	errRedirectLimit scanErrorKind = "redirect_limit"
)

type scanError struct {
	kind scanErrorKind
	err  error
}

func (e *scanError) Error() string { return string(e.kind) }
func (e *scanError) Unwrap() error { return e.err }

func newScanError(kind scanErrorKind, err error) error {
	return &scanError{kind: kind, err: err}
}

type scopePolicy struct {
	rootDomains []string
	ipRanges    []netip.Prefix
	schemes     map[string]bool
	ports       map[string]map[uint16]bool
}

func newScope(root string) (scopePolicy, error) {
	domain, err := normalizeDomain(root)
	if err != nil {
		return scopePolicy{}, newScanError(errInvalidInput, err)
	}
	return scopePolicy{
		rootDomains: []string{domain},
		schemes:     map[string]bool{"https": true, "http": true},
		ports: map[string]map[uint16]bool{
			"https": {443: true},
			"http":  {80: true},
		},
	}, nil
}

func normalizeDomain(value string) (string, error) {
	if value == "" || strings.TrimSpace(value) != value || strings.ContainsAny(value, "/\\:@?#% \t\r\n") {
		return "", errors.New("expected a bare domain name")
	}
	value = strings.TrimSuffix(value, ".")
	if value == "" || strings.HasSuffix(value, ".") {
		return "", errors.New("malformed trailing dot")
	}
	ascii, err := idna.Lookup.ToASCII(value)
	if err != nil {
		return "", errors.New("invalid internationalized hostname")
	}
	ascii = strings.ToLower(ascii)
	if len(ascii) > 253 || strings.Contains(ascii, "..") {
		return "", errors.New("invalid hostname length or labels")
	}
	labels := strings.Split(ascii, ".")
	if len(labels) < 2 {
		return "", errors.New("a fully-qualified root domain is required")
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid DNS label")
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", errors.New("invalid DNS label")
			}
		}
	}
	if !containsASCIIAlpha(labels[len(labels)-1]) || looksLikeLegacyIP(ascii) {
		return "", errors.New("ambiguous or invalid hostname")
	}
	if _, err := netip.ParseAddr(ascii); err == nil {
		return "", errors.New("IP addresses are not accepted as root domains")
	}
	return ascii, nil
}

func containsASCIIAlpha(value string) bool {
	for _, r := range value {
		if r >= 'a' && r <= 'z' {
			return true
		}
	}
	return false
}

func looksLikeLegacyIP(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		value := part
		if strings.HasPrefix(value, "0x") {
			value = value[2:]
			if value == "" {
				return false
			}
			for _, r := range value {
				if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
					return false
				}
			}
			continue
		}
		for _, r := range value {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

func normalizeURLHost(host string) (string, bool, error) {
	if host == "" || strings.Contains(host, "%") {
		return "", false, errors.New("empty host or IPv6 zone identifier")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String(), true, nil
	}
	domain, err := normalizeDomain(host)
	if err != nil {
		return "", false, err
	}
	return domain, false, nil
}

func (s scopePolicy) containsHost(host string, isIP bool) bool {
	if isIP {
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return false
		}
		for _, prefix := range s.ipRanges {
			if prefix.Contains(addr.Unmap()) {
				return true
			}
		}
		return false
	}
	for _, root := range s.rootDomains {
		if host == root || strings.HasSuffix(host, "."+root) {
			return true
		}
	}
	return false
}

func (s scopePolicy) validateURL(target *url.URL) (string, string, uint16, bool, error) {
	if target == nil || target.Opaque != "" || target.User != nil {
		return "", "", 0, false, newScanError(errInvalidInput, errors.New("unexpected URL format"))
	}
	scheme := strings.ToLower(target.Scheme)
	if !s.schemes[scheme] {
		return "", "", 0, false, newScanError(errOutOfScope, errors.New("unsupported scheme"))
	}
	host, isIP, err := normalizeURLHost(target.Hostname())
	if err != nil {
		return "", "", 0, false, newScanError(errInvalidInput, err)
	}
	port := uint16(80)
	if scheme == "https" {
		port = 443
	}
	if rawPort := target.Port(); rawPort != "" {
		parsedPort, parseErr := strconv.ParseUint(rawPort, 10, 16)
		if parseErr != nil || parsedPort == 0 {
			return "", "", 0, false, newScanError(errInvalidInput, errors.New("invalid port"))
		}
		port = uint16(parsedPort)
	}
	if !s.ports[scheme][port] || !s.containsHost(host, isIP) {
		return "", "", 0, false, newScanError(errOutOfScope, errors.New("host, scheme, or port is outside configured scope"))
	}
	if isIP {
		return host, scheme, port, true, nil
	}
	return host, scheme, port, false, nil
}

var prohibitedPrefixes = func() []netip.Prefix {
	values := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
		"100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "fc00::/7",
		"fe80::/10", "ff00::/8",
	}
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefixes = append(prefixes, netip.MustParsePrefix(value))
	}
	return prefixes
}()

func isPermittedIP(address netip.Addr) bool {
	if !address.IsValid() || address.Zone() != "" {
		return false
	}
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() ||
		address.IsLinkLocalUnicast() || address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	for _, prefix := range prohibitedPrefixes {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

func resolveValidated(ctx context.Context, lookup resolver, host string, isIP bool) ([]netip.Addr, error) {
	if isIP {
		address, err := netip.ParseAddr(host)
		if err != nil || !isPermittedIP(address) {
			return nil, newScanError(errBlocked, errors.New("prohibited IP destination"))
		}
		return []netip.Addr{address.Unmap()}, nil
	}
	addresses, err := lookup.LookupNetIP(ctx, "ip", host)
	if err != nil {
		var networkErr net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &networkErr) && networkErr.Timeout() {
			return nil, newScanError(errTimeout, err)
		}
		return nil, newScanError(errDNS, err)
	}
	if len(addresses) == 0 {
		return nil, newScanError(errDNS, errors.New("no addresses returned"))
	}
	unique := make(map[netip.Addr]struct{}, len(addresses))
	for _, address := range addresses {
		if !isPermittedIP(address) {
			return nil, newScanError(errBlocked, errors.New("DNS answer includes a prohibited destination"))
		}
		unique[address.Unmap()] = struct{}{}
	}
	result := make([]netip.Addr, 0, len(unique))
	for address := range unique {
		result = append(result, address)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Less(result[j]) })
	return result, nil
}

type secureScanner struct {
	resolver resolver
	dial     dialContextFunc
	maxBody  int64
	maxHops  int
	slots    chan struct{}
	mu       sync.Mutex
	hosts    map[string]*hostLock
}

type hostLock struct {
	slot  chan struct{}
	users int
}

func newSecureScanner(lookup resolver, dial dialContextFunc) *secureScanner {
	if lookup == nil {
		lookup = net.DefaultResolver
	}
	if dial == nil {
		d := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
		dial = d.DialContext
	}
	return &secureScanner{
		resolver: lookup, dial: dial, maxBody: 1024, maxHops: 5,
		slots: make(chan struct{}, 4), hosts: make(map[string]*hostLock),
	}
}

func (s *secureScanner) acquireHost(ctx context.Context, host string) (func(), error) {
	s.mu.Lock()
	lock := s.hosts[host]
	if lock == nil {
		lock = &hostLock{slot: make(chan struct{}, 1)}
		s.hosts[host] = lock
	}
	lock.users++
	s.mu.Unlock()
	select {
	case lock.slot <- struct{}{}:
		return func() {
			<-lock.slot
			s.mu.Lock()
			lock.users--
			if lock.users == 0 {
				delete(s.hosts, host)
			}
			s.mu.Unlock()
		}, nil
	case <-ctx.Done():
		s.mu.Lock()
		lock.users--
		if lock.users == 0 {
			delete(s.hosts, host)
		}
		s.mu.Unlock()
		return nil, ctx.Err()
	}
}

func (s *secureScanner) check(ctx context.Context, scope scopePolicy, root string) (int, string, []netip.Addr, string, error) {
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return 0, "", nil, "", newScanError(errRequest, ctx.Err())
	default:
		return 0, "", nil, "", newScanError(errBusy, errors.New("concurrency limit reached"))
	}
	ips := []netip.Addr(nil)
	for _, scheme := range []string{"https", "http"} {
		target := &url.URL{Scheme: scheme, Host: root}
		status, server, resolved, err := s.request(ctx, scope, target)
		if err != nil {
			if scheme == "https" && (isRequestFailure(err) || isTimeoutError(err) && ctx.Err() == nil) {
				continue
			}
			return status, server, ips, scheme, err
		}
		ips = resolved
		return status, server, ips, scheme, nil
	}
	return 0, "", ips, "", newScanError(errRequest, errors.New("no HTTP response"))
}

func isRequestFailure(err error) bool {
	var value *scanError
	return errors.As(err, &value) && value.kind == errRequest
}

func isTimeoutError(err error) bool {
	var value *scanError
	return errors.As(err, &value) && value.kind == errTimeout
}

func (s *secureScanner) request(ctx context.Context, scope scopePolicy, target *url.URL) (int, string, []netip.Addr, error) {
	visited := make(map[string]struct{})
	var initialIPs []netip.Addr
	for hop := 0; ; hop++ {
		host, scheme, port, isIP, err := scope.validateURL(target)
		if err != nil {
			return 0, "", initialIPs, err
		}
		target = canonicalURL(target, host, scheme, port)
		key := target.String()
		if _, exists := visited[key]; exists {
			return 0, "", initialIPs, newScanError(errRedirectLimit, errors.New("redirect loop"))
		}
		visited[key] = struct{}{}
		addresses, err := resolveValidated(ctx, s.resolver, host, isIP)
		if err != nil {
			return 0, "", initialIPs, err
		}
		if hop == 0 {
			initialIPs = addresses
		}
		requestCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
		request, err := http.NewRequestWithContext(requestCtx, http.MethodHead, target.String(), nil)
		if err != nil {
			cancel()
			return 0, "", initialIPs, newScanError(errInvalidInput, err)
		}
		request.Header.Set("User-Agent", "ShaifSec-ASM/1.0 (+authorized metadata checks)")
		transport := &http.Transport{
			Proxy: nil, DisableKeepAlives: true, MaxResponseHeaderBytes: 32 * 1024,
			TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 4 * time.Second,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host},
		}
		transport.DialContext = s.pinnedDialer(host, port, addresses)
		releaseHost, lockErr := s.acquireHost(ctx, host)
		if lockErr != nil {
			cancel()
			transport.CloseIdleConnections()
			return 0, "", initialIPs, newScanError(errRequest, lockErr)
		}
		response, requestErr := transport.RoundTrip(request)
		if requestErr != nil {
			releaseHost()
			cancel()
			transport.CloseIdleConnections()
			var networkErr net.Error
			if errors.Is(requestErr, context.DeadlineExceeded) || errors.As(requestErr, &networkErr) && networkErr.Timeout() {
				return 0, "", initialIPs, newScanError(errTimeout, requestErr)
			}
			return 0, "", initialIPs, newScanError(errRequest, requestErr)
		}
		if !isRedirectStatus(response.StatusCode) {
			server := response.Header.Get("Server")
			_, readErr := drainLimited(response.Body, s.maxBody)
			response.Body.Close()
			cancel()
			releaseHost()
			transport.CloseIdleConnections()
			if readErr != nil {
				return 0, "", initialIPs, newScanError(errRequest, errors.New("response body exceeds configured limit"))
			}
			return response.StatusCode, server, initialIPs, nil
		}
		location := response.Header.Get("Location")
		status := response.StatusCode
		server := response.Header.Get("Server")
		response.Body.Close()
		cancel()
		releaseHost()
		transport.CloseIdleConnections()
		if location == "" {
			return status, server, initialIPs, nil
		}
		if hop >= s.maxHops {
			return 0, "", initialIPs, newScanError(errRedirectLimit, errors.New("maximum redirect count exceeded"))
		}
		next, redirectErr := resolveRedirect(target, location)
		if redirectErr != nil {
			return 0, "", initialIPs, redirectErr
		}
		target = next
	}
}

func isRedirectStatus(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func resolveRedirect(current *url.URL, location string) (*url.URL, error) {
	reference, err := url.Parse(location)
	if err != nil || reference.User != nil {
		return nil, newScanError(errInvalidInput, errors.New("malformed redirect URL"))
	}
	next := current.ResolveReference(reference)
	if strings.EqualFold(current.Scheme, "https") && strings.EqualFold(next.Scheme, "http") {
		return nil, newScanError(errOutOfScope, errors.New("HTTPS downgrade redirect is blocked"))
	}
	return next, nil
}

func drainLimited(body io.Reader, limit int64) (int64, error) {
	read, err := io.CopyN(io.Discard, body, limit+1)
	if read > limit {
		return read, errors.New("response body exceeds configured limit")
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return read, err
	}
	return read, nil
}

func canonicalURL(target *url.URL, host, scheme string, port uint16) *url.URL {
	canonical := *target
	canonical.Scheme = scheme
	canonical.Fragment = ""
	canonical.RawFragment = ""
	if canonical.Path == "" {
		canonical.Path = "/"
	}
	defaultPort := uint16(80)
	if scheme == "https" {
		defaultPort = 443
	}
	canonical.Host = host
	if port != defaultPort {
		canonical.Host = net.JoinHostPort(host, strconv.Itoa(int(port)))
	} else if strings.Contains(host, ":") {
		canonical.Host = "[" + host + "]"
	}
	return &canonical
}

func (s *secureScanner) pinnedDialer(host string, port uint16, addresses []netip.Addr) func(context.Context, string, string) (net.Conn, error) {
	_, hostIsIP, _ := normalizeURLHost(host)
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		requestedHost, requestedPort, err := net.SplitHostPort(address)
		if err != nil || requestedPort != strconv.Itoa(int(port)) {
			return nil, errors.New("dial target does not match validated authority")
		}
		normalized, isIP, err := normalizeURLHost(requestedHost)
		if err != nil || normalized != host || isIP != hostIsIP {
			return nil, errors.New("dial hostname does not match validated authority")
		}
		var lastErr error
		for _, candidate := range addresses {
			if !isPermittedIP(candidate) {
				return nil, errors.New("validated destination policy changed")
			}
			destination := net.JoinHostPort(candidate.String(), requestedPort)
			connection, dialErr := s.dial(ctx, "tcp", destination)
			if dialErr != nil {
				lastErr = dialErr
				continue
			}
			remote, parseErr := netip.ParseAddrPort(connection.RemoteAddr().String())
			if parseErr != nil || remote.Addr().Unmap() != candidate.Unmap() || remote.Port() != port {
				connection.Close()
				return nil, errors.New("connected peer differs from validated destination")
			}
			return connection, nil
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("no validated addresses available")
		}
		return nil, lastErr
	}
}

func publicError(err error) (int, string) {
	var scanErr *scanError
	if !errors.As(err, &scanErr) {
		return http.StatusBadRequest, "The request could not be completed."
	}

	switch scanErr.kind {
	case errInvalidInput:
		return http.StatusBadRequest, "Invalid target input."
	case errOutOfScope:
		return http.StatusForbidden, "The destination is outside the configured scope."
	case errDNS:
		return http.StatusBadGateway, "The target could not be resolved."
	case errBlocked:
		return http.StatusForbidden, "The destination is blocked by network safety policy."
	case errTimeout:
		return http.StatusGatewayTimeout, "The target request timed out."
	case errBusy:
		return http.StatusTooManyRequests, "The scanner is at its safe concurrency limit. Try again shortly."
	case errRedirectLimit:
		return http.StatusBadGateway, "The target exceeded the safe redirect policy."
	default:
		return http.StatusBadGateway, "The target did not return a safe metadata response."
	}
}

func errorCategory(err error) string {
	var scanErr *scanError
	if errors.As(err, &scanErr) {
		return string(scanErr.kind)
	}
	return "internal_error"
}
