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
var DialProxyTCP func(context.Context, string, string) (net.Conn, error)
var DialProxyUDP func(context.Context, *net.UDPAddr) (net.PacketConn, error)
var WrapHTTP2Socket func(net.Conn, string) net.Conn

func PrepareTlsConfig(""")
a = text.index("\tvar udpConn *net.UDPConn", text.index("func connectTunnelHTTP3("))
b = text.index("\n\t// without ConnectionIDLength", a)
text = text[:a] + """\tvar udpConn net.PacketConn
\tvar err error
\tif DialProxyUDP != nil {
\t\tudpConn, err = DialProxyUDP(ctx, endpoint)
\t} else {
\t\tlocal := "0.0.0.0:0"
\t\tif endpoint.IP.To4() == nil {
\t\t\tlocal = "[::]:0"
\t\t}
\t\tudpConn, err = (&net.ListenConfig{Control: SocketControl}).ListenPacket(ctx, "udp", local)
\t}
\tif err != nil {
\t\treturn nil, nil, nil, nil, err
\t}
""" + text[b:]
replace('(*net.UDPConn, *http3.Transport', '(net.PacketConn, *http3.Transport', 2)
replace("dialer := &net.Dialer{}", "dialer := &net.Dialer{Control: SocketControl}", 2)
replace('conn, err := dialer.DialContext(ctx, network, endpoint.String())', '''dial := dialer.DialContext
                if DialProxyTCP != nil {
                    dial = DialProxyTCP
                }
                conn, err := dial(ctx, network, endpoint.String())''')
replace("tlsConn := tls.Client(conn, tlsConfig)", """if WrapHTTP2Socket != nil {
\t\t\t\t\tconn = WrapHTTP2Socket(conn, tlsConfig.ServerName)
\t\t\t\t}
\t\t\t\ttlsConn := tls.Client(conn, tlsConfig)""")
path.write_text(text)

path = Path(sys.argv[1]) / "api" / "cloudflare.go"
text = path.read_text()
replace('serial, err := internal.GenerateRandomAndroidSerial()', '''return RegisterWithWireGuardKey(model, locale, jwt, acceptTos, wgKey)
}

func RegisterWithWireGuardKey(model, locale, jwt string, acceptTos bool, wgKey string) (*models.AccountData, error) {
    serial, err := internal.GenerateRandomAndroidSerial()''')
path.write_text(text)

# The Android client uses Cloudflare's current device API hostname.
path = Path(sys.argv[1]) / "internal" / "consts.go"
text = path.read_text()
replace('"https://api.cloudflareclient.com"', '"https://api.devices.cloudflare.com"')
path.write_text(text)
