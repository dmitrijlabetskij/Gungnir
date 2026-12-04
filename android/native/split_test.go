package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestSplitsGoClientHelloWithoutChangingHandshake(t *testing.T) {
	const host = "consumer-masque.cloudflareclient.com"
	client, receiver := net.Pipe()
	defer receiver.Close()
	defer client.Close()
	receiver.SetDeadline(time.Now().Add(2 * time.Second))
	done := make(chan error, 1)
	go func() {
		done <- tls.Client(client, &tls.Config{ServerName: host, NextProtos: []string{"h2"}}).Handshake()
	}()
	header := make([]byte, 5)
	if _, err := io.ReadFull(receiver, header); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, binary.BigEndian.Uint16(header[3:]))
	if _, err := io.ReadFull(receiver, payload); err != nil {
		t.Fatal(err)
	}
	receiver.Close()
	<-done
	record := append(header, payload...)

	head, tail, err := splitHello(record, host, false)
	if err != nil || !bytes.Equal(append(append([]byte(nil), head...), tail...), record) {
		t.Fatalf("TCP split altered the TLS stream: %v", err)
	}
	middle := len(host) / 2
	if !bytes.HasSuffix(head, []byte(host[:middle])) || !bytes.HasPrefix(tail, []byte(host[middle:])) {
		t.Fatal("split is not inside SNI")
	}
	head, tail, err = splitHello(record, host, true)
	if err != nil {
		t.Fatal(err)
	}
	if int(binary.BigEndian.Uint16(head[3:])) != len(head)-5 ||
		int(binary.BigEndian.Uint16(tail[3:])) != len(tail)-5 ||
		!bytes.Equal(append(head[5:], tail[5:]...), payload) {
		t.Fatal("TLS record split altered the handshake transcript")
	}
	if _, _, err := splitHello(record, "unexpected.example", false); err == nil {
		t.Fatal("unexpected SNI accepted")
	}
}
