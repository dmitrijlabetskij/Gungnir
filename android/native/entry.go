package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/txthinking/socks5"
)

type entrySOCKS struct {
	address, password string
}

func newEntrySOCKS(address, password string) (entrySOCKS, error) {
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil || !endpoint.Addr().IsLoopback() || endpoint.Port() == 0 || password == "" {
		return entrySOCKS{}, errors.New("invalid local entry proxy")
	}
	return entrySOCKS{address, password}, nil
}

func (entry entrySOCKS) request(ctx context.Context, request *socks5.Request) (net.Conn, *socks5.Reply, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	client, err := socks5.NewClient(entry.address, "warp", entry.password, 0, 0)
	if err != nil {
		return nil, nil, err
	}
	client.DialTCP = func(network, _, address string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		deadline, _ := ctx.Deadline()
		if err := conn.SetDeadline(deadline); err != nil {
			conn.Close()
			return nil, err
		}
		return conn, nil
	}
	if err := client.Negotiate(nil); err != nil {
		client.Close()
		return nil, nil, err
	}
	reply, err := client.Request(request)
	if err == nil {
		err = client.TCPConn.SetDeadline(time.Time{})
	}
	if err != nil {
		client.Close()
		return nil, nil, err
	}
	return client.TCPConn, reply, nil
}

func (entry entrySOCKS) dialTCP(ctx context.Context, _, endpoint string) (net.Conn, error) {
	kind, address, port, err := socks5.ParseAddress(endpoint)
	if err != nil {
		return nil, err
	}
	conn, _, err := entry.request(ctx, socks5.NewRequest(socks5.CmdConnect, kind, address, port))
	return conn, err
}

func (entry entrySOCKS) dialUDP(ctx context.Context, endpoint *net.UDPAddr) (net.PacketConn, error) {
	control, reply, err := entry.request(ctx, socks5.NewRequest(socks5.CmdUDP, socks5.ATYPIPv4, make([]byte, 4), make([]byte, 2)))
	if err != nil {
		return nil, err
	}
	relay, err := netip.ParseAddrPort(reply.Address())
	if err != nil || relay.Port() == 0 || !(relay.Addr().IsLoopback() || relay.Addr().IsUnspecified()) {
		control.Close()
		return nil, errors.New("entry proxy returned a non-local UDP relay")
	}
	if relay.Addr().IsUnspecified() {
		proxy, _ := netip.ParseAddrPort(entry.address)
		relay = netip.AddrPortFrom(proxy.Addr(), relay.Port())
	}
	packet, err := (&net.Dialer{}).DialContext(ctx, "udp", relay.String())
	if err != nil {
		control.Close()
		return nil, err
	}
	kind, address, port, err := socks5.ParseAddress(endpoint.String())
	if err != nil {
		packet.Close()
		control.Close()
		return nil, err
	}
	header := socks5.NewDatagram(kind, address, port, nil).Bytes()
	return &entryPacketConn{Conn: packet, control: control, endpoint: endpoint, header: header}, nil
}

type entryPacketConn struct {
	net.Conn
	control  net.Conn
	endpoint *net.UDPAddr
	header   []byte
}

func (p *entryPacketConn) Close() error {
	p.control.Close()
	return p.Conn.Close()
}

func (p *entryPacketConn) WriteTo(data []byte, address net.Addr) (int, error) {
	if address.String() != p.endpoint.String() {
		return 0, errors.New("unexpected MASQUE UDP destination")
	}
	packet := make([]byte, 0, len(p.header)+len(data))
	packet = append(append(packet, p.header...), data...)
	if _, err := p.Conn.Write(packet); err != nil {
		return 0, err
	}
	return len(data), nil
}

func (p *entryPacketConn) ReadFrom(data []byte) (int, net.Addr, error) {
	packet := make([]byte, len(data)+len(p.header))
	for {
		n, err := p.Conn.Read(packet)
		if err != nil {
			return 0, nil, err
		}
		if n < len(p.header) || packet[2] != 0 {
			continue
		}
		datagram, err := socks5.NewDatagramFromBytes(packet[:n])
		if err == nil && datagram.Address() == p.endpoint.String() {
			return copy(data, datagram.Data), p.endpoint, nil
		}
	}
}
