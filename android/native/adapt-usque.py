"""Apply the Android socket-control integration to the pinned usque source tree."""
from pathlib import Path
import sys

path = Path(sys.argv[1]) / "api" / "masque.go"
text = path.read_text()

def replace(old, new, count=1):
    global text
    if text.count(old) != count:
        raise SystemExit(f"Unexpected usque source: {old}")
    text = text.replace(old, new)

replace('"strings"', '"strings"\n\t"syscall"')
replace("func PrepareTlsConfig(", """var SocketControl func(string, string, syscall.RawConn) error
var WrapHTTP2Socket func(net.Conn, string) net.Conn

func PrepareTlsConfig(""")
a = text.index("\tvar udpConn *net.UDPConn", text.index("func connectTunnelHTTP3("))
b = text.index("\n\t// without ConnectionIDLength", a)
text = text[:a] + """\tlocal := "0.0.0.0:0"
\tif endpoint.IP.To4() == nil {
\t\tlocal = "[::]:0"
\t}
\tpacket, err := (&net.ListenConfig{Control: SocketControl}).ListenPacket(ctx, "udp", local)
\tif err != nil {
\t\treturn nil, nil, nil, nil, err
\t}
\tudpConn := packet.(*net.UDPConn)
""" + text[b:]
replace("dialer := &net.Dialer{}", "dialer := &net.Dialer{Control: SocketControl}", 2)
replace("tlsConn := tls.Client(conn, tlsConfig)", """if WrapHTTP2Socket != nil {
\t\t\t\t\tconn = WrapHTTP2Socket(conn, tlsConfig.ServerName)
\t\t\t\t}
\t\t\t\ttlsConn := tls.Client(conn, tlsConfig)""")
path.write_text(text)
