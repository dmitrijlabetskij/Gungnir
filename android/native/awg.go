package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Diniboy1123/usque/api"
	"github.com/Diniboy1123/usque/internal"
	"github.com/Diniboy1123/usque/models"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/quic-go/quic-go"
	"github.com/txthinking/socks5"
	"golang.org/x/net/dns/dnsmessage"
)

type awgAccount struct {
	PrivateKey string `json:"private_key"`
	PeerKey    string `json:"peer_key"`
	IPv4       string `json:"ipv4"`
	IPv6       string `json:"ipv6"`
	Endpoint4  string `json:"endpoint_v4"`
	Endpoint6  string `json:"endpoint_v6"`
	Ports      []int  `json:"ports"`
}

func registerAWG() error {
	configureRegistrationDNS(os.Getenv("WARP_REGISTRATION_IPS"))
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	account, err := api.RegisterWithWireGuardKey("Android", "en-US", "", true,
		base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()))
	if err != nil {
		return errors.New("Cloudflare could not register WireGuard")
	}
	if !account.WarpEnabled {
		account, err = enableAWG(account.ID, account.Token)
		if err != nil {
			return err
		}
	}
	if len(account.Config.Peers) == 0 {
		return errors.New("Cloudflare did not return a WireGuard peer")
	}
	peer := account.Config.Peers[0]
	result := awgAccount{base64.StdEncoding.EncodeToString(key.Bytes()), peer.PublicKey,
		account.Config.Interface.Addresses.V4, account.Config.Interface.Addresses.V6,
		peer.Endpoint.V4, peer.Endpoint.V6, peer.Endpoint.Ports}
	if _, _, _, err := result.validate(); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func enableAWG(id, token string) (*models.AccountData, error) {
	if id == "" || token == "" || strings.ContainsAny(id, "/?#") {
		return nil, errors.New("invalid WARP device registration")
	}
	request, err := http.NewRequest(http.MethodPatch, internal.ApiUrl+"/"+internal.ApiVersion+"/reg/"+id,
		bytes.NewBufferString(`{"warp_enabled":true}`))
	if err != nil {
		return nil, err
	}
	for key, value := range internal.Headers {
		request.Header.Set(key, value)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return nil, errors.New("Cloudflare could not enable WARP for WireGuard")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Cloudflare could not enable WireGuard (HTTP %d)", response.StatusCode)
	}
	var account models.AccountData
	if err := json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&account); err != nil {
		return nil, errors.New("invalid WireGuard activation response")
	}
	return &account, nil
}

func (a awgAccount) validate() (addresses []netip.Addr, private, peer string, err error) {
	for _, value := range []string{a.IPv4, a.IPv6} {
		if value == "" {
			continue
		}
		address, err := netip.ParseAddr(strings.SplitN(value, "/", 2)[0])
		if err != nil {
			return nil, "", "", err
		}
		addresses = append(addresses, address)
	}
	secret, e1 := base64.StdEncoding.DecodeString(a.PrivateKey)
	public, e2 := base64.StdEncoding.DecodeString(a.PeerKey)
	if len(addresses) == 0 || e1 != nil || e2 != nil || len(secret) != 32 || len(public) != 32 {
		return nil, "", "", errors.New("invalid WARP WireGuard registration")
	}
	return addresses, hex.EncodeToString(secret), hex.EncodeToString(public), nil
}

type awgRequest struct {
	Account                          awgAccount
	Endpoint, Profile, SNI, Password string
	Port, MTU                        int
}

func runAWG(broker string) error {
	var request awgRequest
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 16384)).Decode(&request); err != nil {
		return err
	}
	return startAWG(broker, request, 0)
}

// Probe small groups with the same socket protection and proxy as the actual
// tunnel. Close all test peers before starting data traffic with this key.
func checkAWG(broker string) error {
	var batch struct {
		Account awgAccount
		Slow    bool
		SNI     string
		Routes  []struct{ Endpoint, Profile string }
	}
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 32768)).Decode(&batch); err != nil {
		return err
	}
	if len(batch.Routes) > 32 {
		return errors.New("too many WARP routes")
	}
	timeout, budget := 800*time.Millisecond, 8*time.Second
	if batch.Slow {
		timeout, budget = 1400*time.Millisecond, 13500*time.Millisecond
	}
	hits := rankAWG(len(batch.Routes), budget, func(index int) error {
		route := batch.Routes[index]
		return startAWG(broker, awgRequest{Account: batch.Account, SNI: batch.SNI, Endpoint: route.Endpoint, Profile: route.Profile, MTU: 1280}, timeout)
	})
	return json.NewEncoder(os.Stdout).Encode(hits)
}

// Keep all successful handshakes, including later ones. A slow socket must
// neither stall the other workers nor discard earlier hits at the deadline.
func rankAWG(count int, budget time.Duration, probe func(int) error) []int {
	type result struct {
		index   int
		elapsed time.Duration
		ok      bool
	}
	jobs := make(chan int, count)
	for i := 0; i < count; i++ {
		jobs <- i
	}
	close(jobs)
	done := make(chan result, count)
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	for range min(count, 4) {
		go func() {
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				start := time.Now()
				err := probe(i)
				done <- result{i, time.Since(start), err == nil}
			}
		}()
	}
	hits := make([]int, 0, count)
	elapsed := make([]time.Duration, count)
collect:
	for range count {
		select {
		case r := <-done:
			if r.ok {
				hits = append(hits, r.index)
				elapsed[r.index] = r.elapsed
			}
		case <-ctx.Done():
			break collect
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return elapsed[hits[i]] < elapsed[hits[j]] })
	return hits
}

func handshakeReady(dev *device.Device, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		stats, err := dev.IpcGet()
		if err != nil {
			return false
		}
		if _, tail, ok := strings.Cut(stats, "last_handshake_time_sec="); ok {
			seconds, _, _ := strings.Cut(tail, "\n")
			if n, _ := strconv.ParseInt(seconds, 10, 64); n > 0 {
				return true
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func startAWG(broker string, request awgRequest, probeTimeout time.Duration) error {
	probe := probeTimeout > 0
	endpoint, err := netip.ParseAddrPort(request.Endpoint)
	if err != nil || !endpoint.Addr().IsGlobalUnicast() || endpoint.Port() == 0 || (!probe && (request.Port < 1 || request.Port > 65535 || request.Password == "")) {
		return errors.New("invalid AWG endpoint or local proxy")
	}
	if request.MTU != 1280 && request.MTU != 1200 && request.MTU != 1100 {
		return errors.New("invalid AWG MTU")
	}
	addresses, private, peer, err := request.Account.validate()
	if err != nil {
		return err
	}
	options, err := awgOptions(request.Profile, request.SNI)
	if err != nil {
		return err
	}
	openSocket := func() (net.PacketConn, error) {
		if address := os.Getenv("GUNGNIR_ENTRY_SOCKS"); address != "" {
			entry, err := newEntrySOCKS(address, os.Getenv("GUNGNIR_ENTRY_PASSWORD"))
			if err != nil {
				return nil, err
			}
			return entry.dialUDP(context.Background(), net.UDPAddrFromAddrPort(endpoint))
		}
		network, address := "udp4", "0.0.0.0:0"
		if endpoint.Addr().Is6() {
			network, address = "udp6", "[::]:0"
		}
		return (&net.ListenConfig{Control: protectedControl(broker)}).ListenPacket(context.Background(), network, address)
	}
	tun, stack, err := netstack.CreateNetTUN(addresses, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, request.MTU)
	if err != nil {
		return err
	}
	dev := device.NewDevice(tun, &awgBind{openSocket: openSocket, endpoint: endpoint}, device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	config := fmt.Sprintf("private_key=%s\n%sreplace_peers=true\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=25\n", private, options, peer, endpoint)
	if err := dev.IpcSet(config); err != nil {
		return err
	}
	if err := dev.Up(); err != nil {
		return err
	}
	if probe {
		if handshakeReady(dev, probeTimeout) {
			return nil
		}
		return errors.New("no WireGuard handshake")
	}
	dial := func(network, _, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		return stack.DialContext(ctx, network, address)
	}
	socks5.DialTCP, socks5.DialUDP = dial, dial
	server, err := socks5.NewClassicServer(net.JoinHostPort("127.0.0.1", strconv.Itoa(request.Port)), "127.0.0.1", "warp", request.Password, 15, 45)
	if err != nil {
		return err
	}
	server.LimitUDP = true
	return server.ListenAndServe(nil)
}

// A connection has one configured peer. Use the same packet socket for both
// the protected physical network and a SOCKS5 UDP association.
type awgBind struct {
	mu         sync.Mutex
	socket     net.PacketConn
	openSocket func() (net.PacketConn, error)
	endpoint   netip.AddrPort
}

func (b *awgBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	socket, err := b.openSocket()
	if err != nil {
		return nil, 0, err
	}
	b.socket = socket
	local := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	receive := func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		for {
			n, source, err := socket.ReadFrom(packets[0])
			if err != nil {
				return 0, err
			}
			if source.String() == b.endpoint.String() {
				sizes[0], endpoints[0] = n, &conn.StdNetEndpoint{AddrPort: b.endpoint}
				return 1, nil
			}
		}
	}
	return []conn.ReceiveFunc{receive}, local.Port(), nil
}

func (b *awgBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket == nil {
		return nil
	}
	err := b.socket.Close()
	b.socket = nil
	return err
}

func (b *awgBind) Send(packets [][]byte, endpoint conn.Endpoint) error {
	b.mu.Lock()
	socket := b.socket
	b.mu.Unlock()
	if socket == nil {
		return net.ErrClosed
	}
	if endpoint.DstToString() != b.endpoint.String() {
		return conn.ErrWrongEndpointType
	}
	address := net.UDPAddrFromAddrPort(b.endpoint)
	for _, packet := range packets {
		if _, err := socket.WriteTo(packet, address); err != nil {
			return err
		}
	}
	return nil
}

func (b *awgBind) SetMark(uint32) error { return nil }
func (b *awgBind) BatchSize() int       { return 1 }
func (b *awgBind) ParseEndpoint(address string) (conn.Endpoint, error) {
	return (&conn.StdNetBind{}).ParseEndpoint(address)
}

func awgOptions(profile, sni string) (string, error) {
	if profile == "NONE" {
		return "", nil
	}
	count, min, spread := 3+randomInt(4), 40+randomInt(25), 20+randomInt(41)
	var initial []byte
	var err error
	switch profile {
	case "LIGHT":
	case "HEAVY":
		count, min, spread = 60+randomInt(61), 20+randomInt(21), 300+randomInt(501)
	case "QUIC":
		initial, err = quicInitial(sni)
	case "DNS":
		var name dnsmessage.Name
		name, err = dnsmessage.NewName(sni + ".")
		if err != nil {
			return "", err
		}
		query := dnsmessage.Message{Header: dnsmessage.Header{ID: uint16(randomInt(65536)), RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
			Additionals: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{
				Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 1232,
			}, Body: &dnsmessage.OPTResource{}}}}
		initial, err = query.Pack()
	case "STUN":
		initial, err = stunInitial()
	case "SIP":
		initial = []byte(fmt.Sprintf("OPTIONS sip:voip.ms SIP/2.0\r\nVia: SIP/2.0/UDP 192.168.1.2:5060;branch=z9hG4bK%d\r\nMax-Forwards: 70\r\nFrom: <sip:user@voip.ms>;tag=%d\r\nTo: <sip:voip.ms>\r\nCall-ID: %d@192.168.1.2\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n", randomInt(1000000000), randomInt(1000000000), randomInt(1000000000)))
	default:
		return "", errors.New("unknown AmneziaWG profile")
	}
	if err != nil {
		return "", err
	}
	options := fmt.Sprintf("jc=%d\njmin=%d\njmax=%d\ns1=0\ns2=0\nh1=1\nh2=2\nh3=3\nh4=4\n", count, min, min+spread)
	if len(initial) > 0 {
		options += fmt.Sprintf("i1=<b 0x%x>\n", initial)
	}
	return options, nil
}

func stunInitial() ([]byte, error) {
	var random [64]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	packet := []byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	copy(packet[8:], random[:12])
	attr := func(kind uint16, value []byte) {
		packet = binary.BigEndian.AppendUint16(packet, kind)
		packet = binary.BigEndian.AppendUint16(packet, uint16(len(value)))
		packet = append(packet, value...)
		packet = append(packet, make([]byte, (4-len(value)%4)%4)...)
	}
	attr(0x0006, []byte(fmt.Sprintf("%x:%x", random[12:14], random[14:16])))
	attr(0x802a, random[16:24])
	attr(0x0024, []byte{0x6e, 0x7f, 0, random[24]})
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)-20+24))
	mac := hmac.New(sha1.New, random[25:47])
	mac.Write(packet)
	attr(0x0008, mac.Sum(nil))
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)-20+8))
	attr(0x8028, binary.BigEndian.AppendUint32(nil, crc32.ChecksumIEEE(packet)^0x5354554e))
	return packet, nil
}

func randomInt(limit int64) int {
	value, err := rand.Int(rand.Reader, big.NewInt(limit))
	if err != nil {
		return 0
	}
	return int(value.Int64())
}

type initialCapture struct {
	net.PacketConn
	mu     sync.Mutex
	packet []byte
}

func (c *initialCapture) WriteTo(packet []byte, _ net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.packet == nil {
		c.packet = append([]byte(nil), packet...)
	}
	return 0, errors.New("QUIC Initial captured")
}

func quicInitial(sni string) ([]byte, error) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer socket.Close()
	capture := &initialCapture{PacketConn: socket}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err = quic.Dial(ctx, capture, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, &tls.Config{ServerName: sni, NextProtos: []string{"h3"}}, &quic.Config{InitialPacketSize: 1200, DisablePathMTUDiscovery: true})
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if len(capture.packet) == 0 {
		return nil, err
	}
	return capture.packet, nil
}
