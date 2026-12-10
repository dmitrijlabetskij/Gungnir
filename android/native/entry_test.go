package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/txthinking/socks5"
)

func TestEntrySOCKS(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			endpoint := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:443"))
			const password = "entry-test-password"
			entry, err := newEntrySOCKS(listener.Addr().String(), password)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			const message = "hello through entry proxy"
			go func() {
				done <- echoEntrySOCKS(listener, udp, password, network, len(message))
			}()
			deadline := time.Now().Add(3 * time.Second)
			ctx, cancel := context.WithDeadline(context.Background(), deadline)
			defer cancel()
			buffer := make([]byte, len(message))
			if network == "tcp" {
				conn, err := entry.dialTCP(ctx, "tcp", endpoint.String())
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				conn.SetDeadline(deadline)
				if _, err := conn.Write([]byte(message)); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(conn, buffer); err != nil {
					t.Fatal(err)
				}
			} else {
				conn, err := entry.dialUDP(ctx, endpoint)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				conn.SetDeadline(deadline)
				if _, err := conn.WriteTo([]byte(message), endpoint); err != nil {
					t.Fatal(err)
				}
				n, source, err := conn.ReadFrom(buffer)
				if err != nil || n != len(message) || source.String() != endpoint.String() {
					t.Fatalf("read UDP message: bytes=%d source=%v error=%v", n, source, err)
				}
			}
			if string(buffer) != message {
				t.Fatal("echo did not return the original message")
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func echoEntrySOCKS(listener net.Listener, udp *net.UDPConn, password, network string, length int) error {
	conn, err := listener.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	server, err := socks5.NewClassicServer(listener.Addr().String(), "127.0.0.1", "warp", password, 3, 3)
	if err != nil {
		return err
	}
	if err := server.Negotiate(conn); err != nil {
		return err
	}
	if _, err := server.GetRequest(conn); err != nil {
		return err
	}
	var bindPort uint16
	if network == "udp" {
		bindPort = udp.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	}
	reply := socks5.NewReply(socks5.RepSuccess, socks5.ATYPIPv4, []byte{127, 0, 0, 1}, []byte{byte(bindPort >> 8), byte(bindPort)})
	if _, err := reply.WriteTo(conn); err != nil {
		return err
	}
	buffer := make([]byte, 1500)
	if network == "tcp" {
		n, err := io.ReadFull(conn, buffer[:length])
		if err == nil {
			_, err = conn.Write(buffer[:n])
		}
		return err
	}
	udp.SetDeadline(time.Now().Add(3 * time.Second))
	n, source, err := udp.ReadFromUDP(buffer)
	if err == nil {
		_, err = udp.WriteToUDP(buffer[:n], source)
	}
	return err
}
