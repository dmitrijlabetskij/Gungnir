package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

func TestWireGuardPeerAcceptsAWGProfiles(t *testing.T) {
	for _, profile := range []string{"QUIC", "STUN", "LIGHT", "DNS", "SIP", "HEAVY", "NONE"} {
		t.Run(profile, func(t *testing.T) {
			options, err := awgOptions(profile, "example.com")
			if err != nil {
				t.Fatal(err)
			}
			clientAddr, serverAddr := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
			clientSocket := testAWGSocket(t)
			serverSocket := testAWGSocket(t)
			clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			server, _ := testAWGPeer(t, serverSocket, serverAddr, serverKey, clientSocket, clientAddr, clientKey, "", false)
			client, engine := testAWGPeer(t, clientSocket, clientAddr, clientKey, serverSocket, serverAddr, serverKey, options, true)
			if !handshakeReady(engine, time.Second) {
				t.Fatal("completed handshake was missed")
			}
			listener, err := server.ListenTCPAddrPort(netip.AddrPortFrom(serverAddr, 8443))
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			go func() {
				if accepted, err := listener.Accept(); err == nil {
					defer accepted.Close()
					_, _ = accepted.Write([]byte("ok"))
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			channel, err := client.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(serverAddr, 8443))
			if err != nil {
				t.Fatal(err)
			}
			defer channel.Close()
			if deadline, ok := ctx.Deadline(); ok {
				_ = channel.SetReadDeadline(deadline)
			}
			answer := make([]byte, 2)
			if _, err := io.ReadFull(channel, answer); err != nil || string(answer) != "ok" {
				t.Fatalf("traffic did not pass through both WireGuard peers: %q, %v", answer, err)
			}
		})
	}
}

func testAWGSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	return socket
}

func testAWGPeer(t *testing.T, socket *net.UDPConn, address netip.Addr, key *ecdh.PrivateKey,
	otherSocket *net.UDPConn, otherAddress netip.Addr, otherKey *ecdh.PrivateKey, options string, keepalive bool) (*netstack.Net, *device.Device) {
	t.Helper()
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{address}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := otherSocket.LocalAddr().(*net.UDPAddr).AddrPort()
	binding := &awgBind{openSocket: func() (net.PacketConn, error) { return socket, nil }, endpoint: endpoint}
	engine := device.NewDevice(tun, binding, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(engine.Close)
	config := fmt.Sprintf("private_key=%s\n%spublic_key=%s\nendpoint=%s\nallowed_ip=%s/32\n",
		hex.EncodeToString(key.Bytes()), options, hex.EncodeToString(otherKey.PublicKey().Bytes()), endpoint, otherAddress)
	if keepalive {
		config += "persistent_keepalive_interval=25\n"
	}
	if err := engine.IpcSet(config); err != nil {
		t.Fatal(err)
	}
	if err := engine.Up(); err != nil {
		t.Fatal(err)
	}
	return stack, engine
}

func TestRankAWGContinuesAfterFirstGroup(t *testing.T) {
	hits := rankAWG(32, time.Second, func(i int) error {
		if i == 0 {
			time.Sleep(30 * time.Millisecond)
			return nil
		}
		if i == 31 {
			return nil
		}
		return fmt.Errorf("unreachable")
	})
	if len(hits) != 2 || hits[0] != 31 || hits[1] != 0 {
		t.Fatalf("expected fast last route before slow first route, got %v", hits)
	}
}
func TestRankAWGKeepsPartialResults(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	hits := rankAWG(8, 100*time.Millisecond, func(i int) error {
		if i != 0 {
			<-release
		}
		return nil
	})
	if len(hits) != 1 || hits[0] != 0 {
		t.Fatalf("lost successful probe: %v", hits)
	}
}
