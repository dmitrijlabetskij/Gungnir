package main

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/Diniboy1123/usque/api"
	"github.com/Diniboy1123/usque/cmd"
	"golang.org/x/sys/unix"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "http":
			return httpCommand()
		case "catalog":
			return catalogCommand()
		case "register-awg":
			return registerAWG()
		}
	}
	if len(os.Args) < 3 {
		return fmt.Errorf("usage: warp-android <masque|xray> <control-socket> [arguments]")
	}
	mode, path := os.Args[1], os.Args[2]
	switch mode {
	case "check-awg":
		return checkAWG(path)
	case "awg":
		return runAWG(path)
	case "direct":
		return directCommand(path)
	case "register":
		configureRegistrationDNS(os.Getenv("WARP_REGISTRATION_IPS"))
		os.Args = append(os.Args[:1], os.Args[3:]...)
		return cmd.Execute()
	case "masque":
		api.SocketControl = protectedControl(path)
		if address := os.Getenv("GUNGNIR_ENTRY_SOCKS"); address != "" {
			entry, err := newEntrySOCKS(address, os.Getenv("GUNGNIR_ENTRY_PASSWORD"))
			if err != nil {
				return err
			}
			api.DialProxyTCP, api.DialProxyUDP = entry.dialTCP, entry.dialUDP
		}
		switch split := os.Getenv("WARP_TLS_SPLIT"); split {
		case "tcp", "records":
			api.WrapHTTP2Socket = func(conn net.Conn, sni string) net.Conn {
				return &splitConn{Conn: conn, sni: sni, records: split == "records"}
			}
		}
		// Native children must never inherit an HTTP proxy that bypasses the selected endpoint.
		for _, variable := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
			"http_proxy", "https_proxy", "no_proxy", "all_proxy"} {
			os.Unsetenv(variable)
		}
		os.Args = append(os.Args[:1], os.Args[3:]...)
		return cmd.Execute()
	case "xray":
		if len(os.Args) != 5 {
			return fmt.Errorf("expected Xray executable and configuration")
		}
		return execXray(path, os.Args[3], os.Args[4])
	default:
		return fmt.Errorf("unknown Android engine mode")
	}
}

func protectedControl(path string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, raw syscall.RawConn) error {
		var requestErr error
		if err := raw.Control(func(fd uintptr) { requestErr = protect(path, int(fd)) }); err != nil {
			return err
		}
		return requestErr
	}
}

func control(path string) (*net.UnixConn, error) {
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return nil, err
	}
	socket := conn.(*net.UnixConn)
	if err := socket.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		socket.Close()
		return nil, err
	}
	return socket, nil
}

func protect(path string, fd int) error {
	socket, err := control(path)
	if err != nil {
		return err
	}
	defer socket.Close()
	if _, _, err := socket.WriteMsgUnix([]byte{'P'}, unix.UnixRights(fd), nil); err != nil {
		return err
	}
	var reply [1]byte
	if n, err := socket.Read(reply[:]); err != nil || n != 1 || reply[0] != 1 {
		return fmt.Errorf("Android did not protect the MASQUE socket")
	}
	return nil
}

func execXray(path, binary, config string) error {
	socket, err := control(path)
	if err != nil {
		return err
	}
	defer socket.Close()
	if _, err := socket.Write([]byte{'T'}); err != nil {
		return err
	}
	reply := make([]byte, 1)
	rights := make([]byte, unix.CmsgSpace(4))
	n, received, flags, _, err := socket.ReadMsgUnix(reply, rights)
	if err != nil {
		return err
	}
	messages, err := unix.ParseSocketControlMessage(rights[:received])
	if err != nil {
		return err
	}
	var descriptors []int
	for _, message := range messages {
		fds, err := unix.ParseUnixRights(&message)
		if err == nil {
			descriptors = append(descriptors, fds...)
		}
	}
	defer func() {
		for _, fd := range descriptors {
			unix.Close(fd)
		}
	}()
	if n != 1 || reply[0] != 1 || flags&unix.MSG_CTRUNC != 0 || len(descriptors) != 1 {
		return fmt.Errorf("Android did not provide the VPN descriptor")
	}
	fd := descriptors[0]
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, 0); err != nil {
		return err
	}
	if err := os.Setenv("XRAY_TUN_FD", strconv.Itoa(fd)); err != nil {
		return err
	}
	socket.Close()
	return unix.Exec(binary, []string{binary, "run", "-config", config}, os.Environ())
}
