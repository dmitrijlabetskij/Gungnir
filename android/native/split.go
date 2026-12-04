package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

type splitConn struct {
	net.Conn
	sni     string
	records bool
	done    bool
}

func (c *splitConn) Write(data []byte) (int, error) {
	if c.done || len(data) == 0 {
		return c.Conn.Write(data)
	}
	c.done = true
	first, second, err := splitHello(data, c.sni, c.records)
	if err != nil {
		return 0, err
	}
	if err := writeAll(c.Conn, first); err != nil {
		return 0, err
	}
	time.Sleep(25 * time.Millisecond)
	if err := writeAll(c.Conn, second); err != nil {
		return 0, err
	}
	return len(data), nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) != 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// Go emits the initial ClientHello as a single TLS record. The original handshake bytes
// and optional following records are kept in both split modes.
func splitHello(data []byte, sni string, records bool) ([]byte, []byte, error) {
	bad := fmt.Errorf("unexpected ClientHello for TLS segmentation")
	if len(data) < 9 || data[0] != 22 || data[1] != 3 || data[5] != 1 {
		return nil, nil, bad
	}
	end := 5 + int(binary.BigEndian.Uint16(data[3:5]))
	helloEnd := 9 + (int(data[6])<<16 | int(data[7])<<8 | int(data[8]))
	if end > len(data) || helloEnd > end || helloEnd < 43 {
		return nil, nil, bad
	}
	hello := data[:helloEnd]
	at := 43 // record and handshake headers, version, random
	for _, width := range []int{1, 2, 1} {
		if _, ok := vector(hello, &at, width); !ok {
			return nil, nil, bad
		}
	}
	extensions, ok := vector(hello, &at, 2)
	if !ok {
		return nil, nil, bad
	}
	base := at - len(extensions)
	for position := 0; position+4 <= len(extensions); {
		tag := binary.BigEndian.Uint16(extensions[position:])
		position += 2
		value, ok := vector(extensions, &position, 2)
		if !ok {
			return nil, nil, bad
		}
		if tag != 0 {
			continue
		}
		var offset int
		entries, ok := vector(value, &offset, 2)
		if !ok {
			return nil, nil, bad
		}
		for index := 0; index < len(entries); {
			nameType := entries[index]
			index++
			name, ok := vector(entries, &index, 2)
			if !ok {
				return nil, nil, bad
			}
			if nameType == 0 && len(name) > 1 && bytes.EqualFold(name, []byte(sni)) {
				cut := base + position - len(value) + 2 + index - len(name) + len(name)/2
				if !records {
					return data[:cut], data[cut:], nil
				}
				first := append([]byte(nil), data[:cut]...)
				binary.BigEndian.PutUint16(first[3:], uint16(cut-5))
				second := make([]byte, 5, 5+len(data)-cut)
				copy(second, data[:3])
				binary.BigEndian.PutUint16(second[3:], uint16(end-cut))
				second = append(second, data[cut:]...)
				return first, second, nil
			}
		}
	}
	return nil, nil, bad
}

func vector(data []byte, offset *int, width int) ([]byte, bool) {
	start := *offset + width
	if start > len(data) {
		return nil, false
	}
	length := int(data[*offset])
	if width == 2 {
		length = int(binary.BigEndian.Uint16(data[*offset:]))
	}
	end := start + length
	if end > len(data) {
		return nil, false
	}
	*offset = end
	return data[start:end], true
}
