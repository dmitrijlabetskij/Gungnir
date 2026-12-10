package org.warpvps.android;

import android.net.Uri;
import android.util.Base64;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;
import java.util.UUID;

final class EntryProfile {
    static final String PREFERENCE = "warp-entry-profile";
    private static final String[] SING_PROTOCOLS = {
            "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "socks", "http"
    };
    private static final String[] XRAY_PROTOCOLS = {
            "vless", "vmess", "trojan", "shadowsocks", "socks", "http"
    };

    final String engine;
    final String protocol;
    final boolean tcpOnly;
    private final JSONObject outbound;

    private EntryProfile(String engine, String protocol, JSONObject outbound) throws JSONException {
        this.engine = engine;
        this.protocol = protocol;
        this.outbound = outbound;
        tcpOnly = "http".equals(protocol) || (Config.SING.equals(engine) && "tcp".equals(outbound.optString("network")));
        if (Config.SING.equals(engine)) {
            int port = outbound.optInt("server_port", 0);
            if (outbound.optString("server").isEmpty() || port < 1 || port > 65535
                    || !outbound.optString("detour").isEmpty() || outbound.has("domain_resolver")) {
                throw new JSONException("Нужен самостоятельный профиль с адресом и портом сервера");
            }
        } else {
            JSONObject stream = outbound.optJSONObject("streamSettings");
            JSONObject xhttp = stream == null ? null : stream.optJSONObject("xhttpSettings");
            JSONObject extra = xhttp == null ? null : xhttp.optJSONObject("extra");
            if (outbound.optJSONObject("proxySettings") != null || (xhttp != null && xhttp.has("downloadSettings"))
                    || (extra != null && extra.has("downloadSettings"))) {
                throw new JSONException("Нужен профиль Xray с одним адресом подключения");
            }
        }
    }

    static EntryProfile parse(String profile) throws JSONException {
        String text = profile.trim();
        if (text.isEmpty() || text.length() > 65536) throw new JSONException("Проверьте размер профиля");
        try {
            if (text.startsWith("{")) return fromDocument(new JSONObject(text));
            Uri uri = Uri.parse(text);
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            switch (scheme) {
                case "vless":
                    String engine = Config.engine(text, Config.AUTO);
                    return new EntryProfile(engine, scheme, Config.SING.equals(engine)
                            ? Config.singOutbound(text) : Config.vless(text, "entry"));
                case "hy2": case "hysteria2":
                    return new EntryProfile(Config.SING, "hysteria2", Config.singOutbound(text));
                case "vmess": return fromDocument(vmess(text, uri));
                case "ss": return fromDocument(shadowsocks(text, uri));
                case "trojan": return fromDocument(server(uri, scheme).put("password", required(uri.getUserInfo()))
                        .put("tls", tls(uri)).put("transport", Config.singTransport(uri)));
                case "tuic":
                    String[] user = credentials(uri);
                    JSONObject tuic = server(uri, scheme).put("uuid", UUID.fromString(user[0]).toString())
                            .put("password", required(user[1])).put("tls", tls(uri));
                    textOption(tuic, "congestion_control", uri, "congestion_control");
                    textOption(tuic, "udp_relay_mode", uri, "udp_relay_mode");
                    if ("1".equals(Config.parameter(uri, "reduce_rtt", "0"))) tuic.put("zero_rtt_handshake", true);
                    return fromDocument(tuic);
                case "socks": case "socks5": case "http": case "https":
                    return fromDocument(proxy(uri, scheme));
                default: throw new JSONException("Неизвестный протокол ссылки. Можно импортировать профиль JSON");
            }
        } catch (IllegalArgumentException | UnsupportedOperationException error) {
            throw new JSONException("Некорректная ссылка первичного сервера");
        }
    }

    private static EntryProfile fromDocument(JSONObject document) throws JSONException {
        JSONArray outbounds = document.optJSONArray("outbounds");
        JSONObject config = document;
        if (outbounds != null) {
            config = null;
            for (int i = 0; i < outbounds.length(); i++) {
                JSONObject candidate = outbounds.getJSONObject(i);
                String type = candidate.optString("type", candidate.optString("protocol"));
                if (Arrays.asList("direct", "freedom", "block", "blackhole", "dns").contains(type)) continue;
                if (config != null) throw new JSONException("Импортируйте профиль с одним первичным сервером");
                config = candidate;
            }
            if (config == null) throw new JSONException("В JSON нет профиля первичного сервера");
        }
        String protocol = config.optString("type");
        if (Arrays.asList(SING_PROTOCOLS).contains(protocol)) return new EntryProfile(Config.SING, protocol, config);
        protocol = config.optString("protocol");
        if (Arrays.asList(XRAY_PROTOCOLS).contains(protocol)) return new EntryProfile(Config.XRAY, protocol, config);
        throw new JSONException("Движки Gungnir не поддерживают этот профиль первичного сервера");
    }

    JSONObject runtimeConfig(int listenPort, int directPort, String password) throws JSONException {
        JSONObject entry = new JSONObject(outbound.toString()).put("tag", "entry");
        if (Config.SING.equals(engine)) {
            entry.put("detour", "physical");
            JSONObject inbound = new JSONObject().put("type", "socks").put("listen", "127.0.0.1")
                    .put("listen_port", listenPort).put("users", new JSONArray().put(new JSONObject()
                            .put("username", "warp").put("password", password)));
            JSONObject detour = new JSONObject().put("type", "socks").put("tag", "physical")
                    .put("server", "127.0.0.1").put("server_port", directPort).put("version", "5")
                    .put("username", "warp").put("password", password);
            return new JSONObject().put("log", new JSONObject().put("level", "warn"))
                    .put("inbounds", new JSONArray().put(inbound)).put("outbounds", new JSONArray().put(entry).put(detour))
                    .put("route", new JSONObject().put("final", "entry"));
        }
        JSONObject stream = entry.optJSONObject("streamSettings");
        if (stream == null) stream = new JSONObject();
        JSONObject sockopt = stream.optJSONObject("sockopt");
        if (sockopt == null) sockopt = new JSONObject();
        entry.put("streamSettings", stream.put("sockopt", sockopt.put("dialerProxy", "physical")));
        return Config.document(new JSONArray().put(Config.probe("entry-in", listenPort, password)),
                new JSONArray().put(entry).put(Config.socks("physical", directPort, password)));
    }

    String serverAddress() {
        String host = outbound.optString("server");
        return (host.contains(":") ? "[" + host + "]" : host) + ":" + outbound.optInt("server_port");
    }

    String displayName(Uri uri) throws JSONException {
        String name = uri.getFragment();
        if ((name == null || name.isEmpty()) && "vmess".equals(protocol) && uri.getUserInfo() == null) {
            name = vmessDocument(uri.toString()).optString("ps");
        }
        return name;
    }

    private static JSONObject server(Uri uri, String protocol) throws JSONException {
        return new JSONObject().put("type", protocol).put("server", Config.host(uri)).put("server_port", Config.port(uri));
    }

    private static JSONObject tls(Uri uri) throws JSONException {
        JSONObject tls = new JSONObject().put("enabled", true).put("server_name", Config.parameter(uri, "sni", Config.host(uri)));
        String alpn = Config.parameter(uri, "alpn", "");
        if (!alpn.isEmpty()) tls.put("alpn", new JSONArray(Arrays.asList(alpn.split(","))));
        return tls;
    }

    private static void textOption(JSONObject object, String key, Uri uri, String param) throws JSONException {
        String value = uri.getQueryParameter(param);
        if (value != null && !value.isEmpty()) object.put(key, value);
    }

    private static String required(String value) throws JSONException {
        if (value == null || value.isEmpty()) throw new JSONException("В профиле отсутствуют данные доступа");
        return value;
    }

    private static String[] credentials(Uri uri) throws JSONException {
        String[] parts = required(uri.getUserInfo()).split(":", 2);
        if (parts.length != 2) throw new JSONException("Укажите имя пользователя и пароль из профиля");
        return parts;
    }

    private static JSONObject proxy(Uri uri, String scheme) throws JSONException {
        boolean socks = scheme.startsWith("socks");
        JSONObject proxy = server(uri, socks ? "socks" : "http");
        if (uri.getPort() < 0 && !"https".equals(scheme)) proxy.put("server_port", socks ? 1080 : 80);
        if (socks) proxy.put("version", "5");
        else if ("https".equals(scheme)) proxy.put("tls", tls(uri));
        if (uri.getUserInfo() != null) {
            String[] user = credentials(uri);
            proxy.put("username", user[0]).put("password", user[1]);
        }
        return proxy;
    }

    private static String decode(String encoded) {
        try { return new String(Base64.decode(encoded, Base64.NO_WRAP | Base64.URL_SAFE), StandardCharsets.UTF_8); }
        catch (IllegalArgumentException error) { return new String(Base64.decode(encoded, Base64.NO_WRAP), StandardCharsets.UTF_8); }
    }

    private static JSONObject vmess(String link, Uri uri) throws JSONException {
        String security = Config.parameter(uri, "encryption", "auto");
        String uuid = uri.getUserInfo();
        int alterId = 0;
        if (uuid == null) {
            JSONObject data = vmessDocument(link);
            String address = data.getString("add");
            if (address.contains(":") && !address.startsWith("[")) address = "[" + address + "]";
            Uri.Builder builder = new Uri.Builder().scheme("vmess").encodedAuthority(address + ":" + data.getInt("port"));
            builder.appendQueryParameter("type", data.optString("net", "tcp"));
            builder.appendQueryParameter("path", data.optString("path", "/"));
            builder.appendQueryParameter("serviceName", data.optString("path"));
            builder.appendQueryParameter("host", data.optString("host"));
            builder.appendQueryParameter("security", data.optString("tls"));
            builder.appendQueryParameter("sni", data.optString("sni"));
            builder.appendQueryParameter("alpn", data.optString("alpn"));
            uri = builder.build();
            uuid = data.getString("id");
            alterId = data.optInt("aid", 0);
            security = data.optString("scy", "auto");
        }
        JSONObject vmess = server(uri, "vmess").put("uuid", UUID.fromString(uuid).toString())
                .put("security", security).put("alter_id", alterId).put("transport", Config.singTransport(uri));
        String transportSecurity = Config.parameter(uri, "security", "none");
        if ("tls".equals(transportSecurity)) vmess.put("tls", tls(uri));
        else if (!"none".equals(transportSecurity)) throw new JSONException("Для этого профиля VMess требуется JSON");
        return vmess;
    }

    private static JSONObject vmessDocument(String link) throws JSONException {
        return new JSONObject(decode(link.substring(link.indexOf("://") + 3).split("#", 2)[0]));
    }

    private static JSONObject shadowsocks(String link, Uri uri) throws JSONException {
        if (uri.getEncodedAuthority() != null && !uri.getEncodedAuthority().contains("@")) {
            uri = Uri.parse("ss://" + decode(link.substring(link.indexOf("://") + 3).split("[#?]", 2)[0]));
        }
        if (uri.getQueryParameter("plugin") != null) throw new JSONException("Для Shadowsocks с плагином импортируйте JSON sing-box");
        String user = required(uri.getUserInfo());
        if (!user.contains(":")) user = decode(user);
        String[] parts = user.split(":", 2);
        if (parts.length != 2) throw new JSONException("В профиле Shadowsocks отсутствует метод или пароль");
        return server(uri, "shadowsocks").put("method", required(parts[0])).put("password", required(parts[1]));
    }
}
