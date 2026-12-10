package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/txthinking/socks5"
	"golang.org/x/net/proxy"
)

type netRequest struct {
	URL      string `json:"url"`
	Ports    []int  `json:"ports"`
	Password string `json:"password"`
	Limit    int64  `json:"limit"`
}

func httpCommand() error {
	var request netRequest
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 64<<10)).Decode(&request); err != nil {
		return err
	}
	target, err := url.Parse(request.URL)
	if err != nil || target.Hostname() == "" || target.User != nil ||
		(target.Scheme != "https" && target.Scheme != "http") {
		return errors.New("invalid URL")
	}
	if len(request.Ports) == 0 || len(request.Ports) > 32 {
		return errors.New("invalid proxy count")
	}
	for _, port := range request.Ports {
		if port == 0 && request.Password == "" && len(request.Ports) == 1 && request.Limit > 0 {
			continue
		}
		if port < 1 || port > 65535 || request.Password == "" {
			return errors.New("invalid proxy port")
		}
	}
	if request.Limit > 0 {
		if len(request.Ports) != 1 || request.Limit > 32<<20 {
			return errors.New("invalid download limit")
		}
		body, _, err := fetchHTTP(target, request.Ports[0], request.Password, request.Limit)
		if err == nil {
			_, err = os.Stdout.Write(body)
		}
		return err
	}
	results := make([]int64, len(request.Ports))
	var wait sync.WaitGroup
	slots := make(chan struct{}, 12)
	for i, port := range request.Ports {
		wait.Add(1)
		go func(i, port int) {
			defer wait.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			_, latency, err := fetchHTTP(target, port, request.Password, 0)
			results[i] = -1
			if err == nil {
				results[i] = latency
			}
		}(i, port)
	}
	wait.Wait()
	return json.NewEncoder(os.Stdout).Encode(results)
}

func fetchHTTP(target *url.URL, port int, password string, limit int64) ([]byte, int64, error) {
	timeout := 5 * time.Second
	if limit > 0 {
		timeout = 25 * time.Second
	}
	if limit > 16<<20 {
		timeout = 65 * time.Second
	}
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	var dialContext = dialer.DialContext
	if password != "" {
		socks, err := proxy.SOCKS5("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
			&proxy.Auth{User: "warp", Password: password}, dialer)
		if err != nil {
			return nil, 0, err
		}
		dialContext = socks.(proxy.ContextDialer).DialContext
	}
	transport := &http.Transport{DialContext: dialContext, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 5 * time.Second}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 5 || req.URL.User != nil || (req.URL.Scheme != "https" &&
			(req.URL.Scheme != "http" || target.Scheme == "https")) {
			return errors.New("invalid redirect")
		}
		return nil
	}}
	start := time.Now()
	req, err := http.NewRequest(http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, 0, err
	}
	var firstByte time.Duration
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotFirstResponseByte: func() { firstByte = time.Since(start) },
	}))
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, httpFailure(err, "request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if limit == 0 {
		return nil, firstByte.Milliseconds(), nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, 0, httpFailure(err, "download interrupted")
	}
	if int64(len(body)) > limit {
		return nil, 0, errors.New("response exceeds size limit")
	}
	return body, firstByte.Milliseconds(), nil
}

func httpFailure(err error, fallback string) error {
	var netError net.Error
	var certificate x509.UnknownAuthorityError
	if errors.As(err, &netError) && netError.Timeout() {
		return errors.New("request timed out")
	}
	if errors.As(err, &certificate) {
		return errors.New("certificate rejected")
	}
	return errors.New(fallback)
}

func configureRegistrationDNS(addresses string) {
	const registrationHost = "api.devices.cloudflare.com"
	var candidates []string
	seen := make(map[string]bool)
	for _, address := range append(strings.Split(addresses, ","),
		"162.159.137.105", "2606:4700:7::a29f:8969", "162.159.138.105", "2606:4700:7::a29f:8a69") {
		if ip := net.ParseIP(address); ip != nil && !seen[ip.String()] {
			candidates = append(candidates, address)
			seen[ip.String()] = true
		}
	}
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: &tls.Config{ServerName: host}}
		if host != registrationHost {
			return tlsDialer.DialContext(ctx, network, address)
		}
		for _, candidate := range candidates {
			attempt, cancel := context.WithTimeout(ctx, 4*time.Second)
			conn, err := tlsDialer.DialContext(attempt, network, net.JoinHostPort(candidate, port))
			cancel()
			if err == nil {
				return conn, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		return nil, errors.New("Cloudflare registration server is unavailable")
	}
	http.DefaultClient.Transport = transport
	http.DefaultClient.Timeout = 12 * time.Second
}

func directCommand(path string) error {
	var request struct {
		Port     int
		Password string
		DNS      string
	}
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 4096)).Decode(&request); err != nil {
		return err
	}
	if _, err := netip.ParseAddr(request.DNS); err != nil || request.Port <= 0 || request.Port > 65535 || request.Password == "" {
		return errors.New("invalid direct proxy settings")
	}
	physical := &net.Dialer{Control: protectedControl(path), Timeout: 5 * time.Second}
	physical.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		dns := &net.Dialer{Control: protectedControl(path), Timeout: 3 * time.Second}
		return dns.DialContext(ctx, network, net.JoinHostPort(request.DNS, "53"))
	}}
	dial := func(network, _, address string) (net.Conn, error) { return physical.Dial(network, address) }
	socks5.DialTCP, socks5.DialUDP = dial, dial
	server, err := socks5.NewClassicServer(net.JoinHostPort("127.0.0.1", strconv.Itoa(request.Port)),
		"127.0.0.1", "warp", request.Password, 15, 45)
	if err != nil {
		return err
	}
	server.LimitUDP = true
	return server.ListenAndServe(nil)
}

// GeoSiteList and GeoIPList share an envelope of field 1 messages with field 1 names.
func catalogCommand() error {
	data, err := io.ReadAll(io.LimitReader(bufio.NewReader(os.Stdin), (32<<20)+1))
	if err != nil || len(data) > 32<<20 {
		return errors.New("invalid DAT size")
	}
	names := make(map[string]bool)
	for len(data) != 0 {
		key, value, rest, err := field(data)
		if err != nil {
			return err
		}
		data = rest
		if key != 10 {
			continue
		}
		for len(value) != 0 {
			tag, name, following, err := field(value)
			if err != nil {
				return err
			}
			value = following
			if tag == 10 {
				candidate := strings.ToLower(string(name))
				if validTag(candidate) {
					names[candidate] = true
				}
				break
			}
		}
	}
	result := make([]string, 0, len(names))
	for name := range names {
		result = append(result, name)
	}
	if len(result) == 0 {
		return errors.New("no lists in DAT")
	}
	sort.Strings(result)
	return json.NewEncoder(os.Stdout).Encode(result)
}

func validTag(name string) bool {
	if len(name) == 0 || len(name) > 100 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("-_!.", c)) {
			return false
		}
	}
	return true
}

func field(data []byte) (key uint64, payload, rest []byte, err error) {
	key, n := binary.Uvarint(data)
	if n <= 0 || key>>3 == 0 {
		return 0, nil, nil, errors.New("invalid protobuf tag")
	}
	data = data[n:]
	var size uint64
	switch key & 7 {
	case 0:
		_, n = binary.Uvarint(data)
		if n <= 0 {
			return 0, nil, nil, errors.New("invalid protobuf number")
		}
		size = uint64(n)
	case 1:
		size = 8
	case 2:
		size, n = binary.Uvarint(data)
		if n <= 0 {
			return 0, nil, nil, errors.New("invalid protobuf length")
		}
		data = data[n:]
	case 5:
		size = 4
	default:
		return 0, nil, nil, errors.New("invalid protobuf wire type")
	}
	if size > uint64(len(data)) {
		return 0, nil, nil, io.ErrUnexpectedEOF
	}
	return key, data[:size], data[size:], nil
}
