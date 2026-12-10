package org.warpvps.android;

import android.net.Uri;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.UUID;

final class Config {
    static JSONObject masque(String text) throws JSONException {
        JSONObject profile = new JSONObject(text);
        for (String required : new String[]{"private_key", "endpoint_pub_key", "ipv4", "ipv6"}) {
            if (profile.optString(required).isEmpty()) {
                throw new JSONException("В профиле MASQUE нет " + required);
            }
        }
        // Only use ip literals from imported profiles. The tunnel must start with no outside DNS.
        for (String key : new String[]{"endpoint_v4", "endpoint_h2_v4"}) {
            String address = profile.optString(key);
            if (!address.isEmpty() && !isIPv4(address)) {
                throw new JSONException("Нужен IPv4-адрес в " + key);
            }
        }
        for (String key : new String[]{"endpoint_v6", "endpoint_h2_v6"}) {
            String address = profile.optString(key);
            if (!address.isEmpty() && !isIPv6(address)) {
                throw new JSONException("Нужен IPv6-адрес в " + key);
            }
        }
        return profile;
    }

    private static boolean isIPv4(String address) {
        String[] parts = address.split("\\.", -1);
        if (parts.length != 4) return false;
        for (String part : parts) {
            if (!part.matches("[0-9]{1,3}") || Integer.parseInt(part) > 255) return false;
        }
        int first = Integer.parseInt(parts[0]);
        return first > 0 && first != 127 && first < 224;
    }

    private static boolean isIPv6(String address) {
        if (!address.contains(":") || !address.matches("[0-9a-fA-F:.]+")) return false;
        try {
            java.net.InetAddress ip = java.net.InetAddress.getByName(address);
            return ip instanceof java.net.Inet6Address && !ip.isLoopbackAddress() && !ip.isAnyLocalAddress();
        } catch (java.net.UnknownHostException error) {
            return false;
        }
    }

    static final String AUTO = "auto", XRAY = "xray", SING = "sing-box";

    static String engine(String link, String choice) throws JSONException {
        Uri uri = Uri.parse(link);
        boolean hysteria = "hysteria2".equalsIgnoreCase(uri.getScheme()) || "hy2".equalsIgnoreCase(uri.getScheme());
        boolean xhttp = "xhttp".equals(parameter(uri, "type", "tcp"));
        if (!hysteria && !"vless".equalsIgnoreCase(uri.getScheme())) throw new JSONException("Неподдерживаемый протокол");
        if (AUTO.equals(choice)) return hysteria || "http".equals(parameter(uri,"type","tcp")) ? SING : XRAY;
        if ((hysteria && XRAY.equals(choice)) || (xhttp && SING.equals(choice))) {
            throw new JSONException(hysteria ? "Hysteria2 требует sing-box" : "XHTTP требует Xray");
        }
        return choice;
    }

    static void validate(String link, String engine) throws JSONException {
        if (SING.equals(engine(link, engine))) sing(link, 1, 2, "validate");
        else vless(link, "vps");
    }

    private static String uuid(Uri uri) throws JSONException {
        try {
            String id = uri.getUserInfo();
            if (id == null || !id.matches("[0-9a-fA-F-]{36}")) throw new IllegalArgumentException();
            return UUID.fromString(id).toString();
        } catch (Exception error) {
            throw new JSONException("Некорректный UUID профиля VLESS");
        }
    }

    static int port(Uri uri) throws JSONException {
        int port = uri.getPort() == -1 ? 443 : uri.getPort();
        if (uri.getHost() == null || uri.getHost().isEmpty() || port < 1 || port > 65535)
            throw new JSONException("Некорректный адрес VPS");
        return port;
    }

    static String host(Uri uri) {
        String host=uri.getHost();
        if(host!=null && host.startsWith("[") && host.endsWith("]")) return host.substring(1,host.length()-1);
        return host;
    }

    static JSONObject vless(String link, String tag) throws JSONException {
        Uri uri = Uri.parse(link);
        if (!"vless".equalsIgnoreCase(uri.getScheme())) throw new JSONException("Введите ссылку VLESS");
        String id = uuid(uri);
        int port = port(uri);
        String transport = parameter(uri, "type", "tcp");
        String security = parameter(uri, "security", "none");
        JSONObject stream = new JSONObject().put("security", security)
                .put("sockopt", new JSONObject().put("dialerProxy", "masque"));
        switch (transport) {
            case "tcp":
            case "raw":
                stream.put("network", "raw");
                break;
            case "xhttp":
                stream.put("network", "xhttp").put("xhttpSettings", new JSONObject()
                        .put("path", parameter(uri, "path", "/"))
                        .put("host", parameter(uri, "host", ""))
                        .put("mode", parameter(uri, "mode", "auto")));
                break;
            case "ws":
                JSONObject headers = new JSONObject();
                String wsHost = parameter(uri, "host", "");
                if (!wsHost.isEmpty()) headers.put("Host", wsHost);
                stream.put("network", "ws").put("wsSettings", new JSONObject()
                        .put("path", parameter(uri, "path", "/")).put("headers", headers));
                break;
            case "grpc":
                stream.put("network", "grpc").put("grpcSettings", new JSONObject()
                        .put("serviceName", parameter(uri, "serviceName", "")));
                break;
            case "httpupgrade":
                stream.put("network", "httpupgrade").put("httpupgradeSettings", new JSONObject()
                        .put("path", parameter(uri, "path", "/")).put("host", parameter(uri, "host", "")));
                break;
            default:
                throw new JSONException("Xray не поддерживает выбранный транспорт");
        }
        String sni = parameter(uri, "sni", host(uri));
        switch (security) {
            case "reality":
                String key = parameter(uri, "pbk", "");
                if (key.isEmpty()) throw new JSONException("В профиле Reality нет публичного ключа");
                stream.put("realitySettings", new JSONObject()
                        .put("serverName", sni).put("publicKey", key)
                        .put("shortId", parameter(uri, "sid", ""))
                        .put("fingerprint", parameter(uri, "fp", "chrome"))
                        .put("spiderX", parameter(uri, "spx", "/")));
                break;
            case "tls":
                stream.put("tlsSettings", new JSONObject().put("serverName", sni)
                        .put("fingerprint", parameter(uri, "fp", "chrome")));
                break;
            case "none":
                break;
            default:
                throw new JSONException("Неподдерживаемые параметры TLS профиля");
        }
        JSONObject user = new JSONObject().put("id", id).put("encryption", "none");
        String flow = parameter(uri, "flow", "");
        if (!flow.isEmpty()) user.put("flow", flow);
        JSONObject server = new JSONObject().put("address", host(uri)).put("port", port)
                .put("users", array(user));
        return new JSONObject().put("tag", tag).put("protocol", "vless")
                .put("settings", new JSONObject().put("vnext", array(server))).put("streamSettings", stream);
    }

    static JSONObject socks(String tag,int port,String password) throws JSONException {
        return new JSONObject().put("tag",tag).put("protocol","socks").put("settings",new JSONObject()
                .put("servers",array(new JSONObject().put("address","127.0.0.1").put("port",port)
                        .put("users",array(new JSONObject().put("user","warp").put("pass",password))))));
    }

    static JSONObject probe(String tag,int port,String password) throws JSONException {
        return new JSONObject().put("tag",tag).put("protocol","socks").put("listen","127.0.0.1").put("port",port)
                .put("settings",new JSONObject().put("auth","password").put("udp",true)
                        .put("accounts",array(new JSONObject().put("user","warp").put("pass",password))));
    }

    static JSONObject xray(String link,int warpPort,int probePort,String password,
                           int directPort,int singPort,JSONArray rules) throws JSONException {
        JSONObject warp = socks("masque",warpPort,password);
        JSONObject vps = link.isEmpty() ? warp : singPort > 0 ? socks("vps",singPort,password) : vless(link,"vps");
        String out = link.isEmpty() ? "masque" : "vps";
        JSONArray outbounds = link.isEmpty() ? array(warp) : array(vps,warp);
        outbounds.put(new JSONObject().put("tag","block").put("protocol","blackhole"));
        if (directPort > 0) outbounds.put(socks("direct",directPort,password));
        JSONArray inbounds = array(probe("probe",probePort,password),
                new JSONObject().put("tag","vpn").put("protocol","tun")
                        .put("settings",new JSONObject().put("name","warp-vps").put("mtu",1280))
                        .put("sniffing",new JSONObject().put("enabled",true).put("routeOnly",true)
                                .put("destOverride",new JSONArray().put("http").put("tls").put("quic"))));
        JSONArray routes = new JSONArray();
        routes.put(new JSONObject().put("type","field").put("inboundTag",new JSONArray().put("probe")).put("outboundTag",out));
        for (int i=0;i<rules.length();i++) {
            JSONObject item=rules.getJSONObject(i);
            String action=item.getString("action");
            String kind=item.getString("kind"), value=item.getString("value");
            JSONObject route=new JSONObject().put("type","field").put("inboundTag",new JSONArray().put("vpn"))
                    .put("outboundTag","proxy".equals(action)?out:action);
            if ("remote".equals(kind)) {
                JSONObject matches=item.getJSONObject("matches");
                for(String key:new String[]{"domain","ip"}) {
                    JSONArray values=matches.getJSONArray(key);
                    if(values.length()>0) routes.put(new JSONObject(route.toString()).put(key,values));
                }
                continue;
            }
            switch (kind) {
                case "domain": route.put("domain",new JSONArray().put("domain:"+value)); break;
                case "ip": route.put("ip",new JSONArray().put(value)); break;
                case "geosite": route.put("domain",new JSONArray().put("ext:geosite.dat:"+value)); break;
                case "geoip": route.put("ip",new JSONArray().put("ext:geoip.dat:"+value)); break;
                default: throw new JSONException("Неподдерживаемый тип правила");
            }
            routes.put(route);
        }
        return document(inbounds,outbounds).put("routing",new JSONObject().put("domainStrategy","AsIs").put("rules",routes));
    }

    static JSONObject document(JSONArray inbounds,JSONArray outbounds) throws JSONException {
        return new JSONObject().put("log",new JSONObject().put("loglevel","warning"))
                .put("inbounds",inbounds).put("outbounds",outbounds);
    }

    static JSONObject singOutbound(String link) throws JSONException {
        Uri uri=Uri.parse(link);
        boolean hy="hysteria2".equalsIgnoreCase(uri.getScheme()) || "hy2".equalsIgnoreCase(uri.getScheme());
        JSONObject vps=new JSONObject().put("type",hy?"hysteria2":"vless").put("tag","vps")
                .put("server",host(uri)).put("server_port",port(uri));
        String security=parameter(uri,"security","none");
        JSONObject tls=new JSONObject().put("enabled",true).put("server_name",parameter(uri,"sni",host(uri)));
        if (hy) {
            String secret=uri.getUserInfo();
            if (secret==null || secret.isEmpty()) throw new JSONException("В профиле Hysteria2 нет пароля");
            vps.put("password",secret);
            tls.put("insecure","1".equals(parameter(uri,"insecure","0")));
            String obfs=parameter(uri,"obfs","");
            if (!obfs.isEmpty()) {
                if (!"salamander".equals(obfs)) throw new JSONException("Неподдерживаемая обфускация Hysteria2");
                vps.put("obfs",new JSONObject().put("type",obfs).put("password",parameter(uri,"obfs-password","")));
            }
            vps.put("tls",tls);
        } else {
            vps.put("uuid",uuid(uri));
            String flow=parameter(uri,"flow","");
            if (!flow.isEmpty()) vps.put("flow",flow);
            if ("reality".equals(security) || "tls".equals(security)) {
                tls.put("utls",new JSONObject().put("enabled",true).put("fingerprint",parameter(uri,"fp","chrome")));
                if ("reality".equals(security)) tls.put("reality",new JSONObject().put("enabled",true)
                        .put("public_key",parameter(uri,"pbk","")).put("short_id",parameter(uri,"sid","")));
                vps.put("tls",tls);
            } else if (!"none".equals(security)) throw new JSONException("Неподдерживаемый TLS");
            vps.put("transport", singTransport(uri));
        }
        return vps;
    }

    static JSONObject singTransport(Uri uri) throws JSONException {
        String kind=parameter(uri,"type","tcp");
        JSONObject transport=new JSONObject().put("type",kind);
        switch (kind) {
            case "tcp": case "raw": return null;
            case "ws": case "httpupgrade":
                transport.put("path",parameter(uri,"path","/"));
                String host=parameter(uri,"host","");
                if (!host.isEmpty()) {
                    if ("ws".equals(kind)) transport.put("headers",new JSONObject().put("Host",host));
                    else transport.put("host",host);
                }
                return transport;
            case "grpc": return transport.put("service_name",parameter(uri,"serviceName",""));
            case "http": return transport.put("path",parameter(uri,"path","/")).put("host",new JSONArray()
                    .put(parameter(uri,"host",host(uri))));
            default: throw new JSONException("sing-box не поддерживает выбранный транспорт");
        }
    }

    static JSONObject sing(String link,int warpPort,int listenPort,String password) throws JSONException {
        JSONObject vps=singOutbound(link).put("detour","masque");
        JSONObject inbound=new JSONObject().put("type","socks").put("listen","127.0.0.1").put("listen_port",listenPort)
                .put("users",array(new JSONObject().put("username","warp").put("password",password)));
        JSONObject masque=new JSONObject().put("type","socks").put("tag","masque").put("server","127.0.0.1")
                .put("server_port",warpPort).put("version","5").put("username","warp").put("password",password);
        return new JSONObject().put("log",new JSONObject().put("level","warn")).put("inbounds",array(inbound))
                .put("outbounds",array(vps,masque)).put("route",new JSONObject().put("final","vps"));
    }

    static String parameter(Uri uri, String name, String fallback) {
        String value = uri.getQueryParameter(name);
        return value == null || value.isEmpty() ? fallback : value;
    }

    private static JSONArray array(JSONObject... objects) {
        JSONArray array = new JSONArray();
        for (JSONObject object : objects) array.put(object);
        return array;
    }
}
