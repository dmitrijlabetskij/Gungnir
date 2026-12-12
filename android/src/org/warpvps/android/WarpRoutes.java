package org.warpvps.android;

import android.content.Context;
import android.content.SharedPreferences;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Random;
import org.json.JSONArray;
import org.json.JSONObject;

final class WarpRoutes {
    static final String ACCOUNT = "warp-amneziawg-account";
    private static final String URL = "https://raw.githubusercontent.com/alexus282/ByeByeRKN/main/catalog/warp.json";
    private static final String KEY = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAERscadfs5qqBgSpgJNZF550sHGZapwRt3OtY4gbio/jbrKRZ+Jiza6k+nW2IfAC+x/Y018ms78OW0TMlQSoigvw==";
    private static final String LTE_ENDPOINT = "162.159.195.182:3581";
    private static final String[] PRESETS = {"QUIC", "STUN", "LIGHT", "DNS", "SIP", "HEAVY", "NONE"};
    private final JSONArray ports, prefixes, ipv6Prefixes, known, disguises;
    final int version;

    private WarpRoutes(byte[] bytes) throws Exception {
        JSONObject settings = new JSONObject(new String(bytes, StandardCharsets.UTF_8));
        version = settings.getInt("version");
        ports = settings.getJSONArray("ports");
        prefixes = settings.getJSONArray("prefixes");
        ipv6Prefixes = settings.getJSONArray("v6Prefixes");
        known = settings.getJSONArray("wellKnown");
        disguises = settings.getJSONArray("quicSni");
        if (version < 1 || ports.length()==0 || ports.length()>1000 || prefixes.length()==0 || disguises.length()==0)
            throw new IllegalArgumentException();
        for (int i=0;i<ports.length();i++) {
            int port = ports.getInt(i);
            if (port<1 || port>65535) throw new IllegalArgumentException();
        }
        check(prefixes, "([0-9]{1,3}[.]){3}");
        check(ipv6Prefixes, "[a-fA-F0-9:]{6,37}");
        check(known, "([0-9.]{7,15}|\\[[a-fA-F0-9:]{2,39}\\]):[0-9]{1,5}");
        check(disguises, "[a-zA-Z0-9.-]{3,253}");
    }

    private static void check(JSONArray values, String pattern) throws Exception {
        if (values.length()>1000) throw new IllegalArgumentException();
        for (int i=0;i<values.length();i++)
            if (!values.getString(i).matches(pattern)) throw new IllegalArgumentException();
    }

    static WarpRoutes verified(byte[] data, String signature) throws Exception {
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(KeyFactory.getInstance("EC").generatePublic(
                new X509EncodedKeySpec(Base64.getDecoder().decode(KEY))));
        verifier.update(data);
        if (!verifier.verify(Base64.getDecoder().decode(signature.trim()))) throw new SecurityException();
        return new WarpRoutes(data);
    }

    static WarpRoutes load(Context context) throws Exception {
        WarpRoutes bundled;
        try (InputStream input = context.getAssets().open("warp-routes.json")) {
            bundled = new WarpRoutes(Store.read(input, 65536));
        }
        SharedPreferences cache = context.getSharedPreferences("warp-catalog", Context.MODE_PRIVATE);
        if (cache.contains("data")) try {
            WarpRoutes saved = verified(Base64.getDecoder().decode(cache.getString("data","")),cache.getString("sig",""));
            if (saved.version > bundled.version) return saved;
        } catch (Exception invalidCache) {
            cache.edit().clear().apply();
        }
        return bundled;
    }

    static synchronized void refresh(Context context, NativeTools tools) {
        try {
            WarpRoutes current = load(context);
            SharedPreferences cache = context.getSharedPreferences("warp-catalog", Context.MODE_PRIVATE);
            long now = System.currentTimeMillis();
            long age = now-cache.getLong("checked",0);
            if (age>=0 && age<86400000L) return;
            byte[] data = tools.fetch(URL,0,"",65536);
            String sig = new String(tools.fetch(URL+".sig",0,"",512),StandardCharsets.US_ASCII);
            WarpRoutes update = verified(data,sig);
            SharedPreferences.Editor editor = cache.edit().putLong("checked",now);
            if (update.version>current.version) editor.putString("data",Base64.getEncoder().encodeToString(data)).putString("sig",sig);
            editor.apply();
        } catch (Exception unavailable) {
            // Keep the last signed catalog even if GitHub is unreachable.
        }
    }

    String sni(long network, int retries) {
        int first = new Random(network).nextInt(disguises.length());
        return disguises.optString((first + retries % disguises.length()) % disguises.length(), "www.cloudflare.com");
    }

    static final class Awg {
        final String endpoint, profile;
        final int mtu;
        Awg(String endpoint, String profile, int mtu) {
            this.endpoint=endpoint; this.profile=profile; this.mtu=mtu;
        }
        String key() { return "AWG-"+profile+"-"+endpoint+"-"+mtu; }
    }

    List<Awg> amnezia(JSONObject account, boolean ipv6, String saved, boolean cellular) {
        Random random = new Random();
        LinkedHashSet<String> endpoints = new LinkedHashSet<>();
        addEndpoint(endpoints, account.optString("endpoint_v4"), ipv6);
        if (ipv6) addEndpoint(endpoints, account.optString("endpoint_v6"), true);
        for (int i=0;i<known.length();i++) addEndpoint(endpoints, known.optString(i), ipv6);
        List<String> families = new ArrayList<>();
        for (int i=0;i<prefixes.length();i++) families.add(prefixes.optString(i));
        // Include the observed LTE endpoint only while its network and port
        // are present in the signed catalog. It must pass the same checks.
        if (cellular && families.contains("162.159.195.")) {
            for (int i=0;i<ports.length();i++)
                if (ports.optInt(i)==3581) endpoints.add(LTE_ENDPOINT);
        }
        Collections.shuffle(families,random);
        JSONArray assigned = account.optJSONArray("ports");
        if (assigned!=null && assigned.length()>0 && !endpoints.isEmpty()) {
            int port = assigned.optInt(random.nextInt(assigned.length()));
            if (port>0 && port<=65535) endpoints.add(withPort(endpoints.iterator().next(),port));
        }
        List<String> fixed = new ArrayList<>(endpoints);
        endpoints.clear();
        for (int i=0;i<64 && endpoints.size()<32;i++) {
            if (i<fixed.size()) endpoints.add(fixed.get(i));
            if (endpoints.size()==32) break;
            endpoints.add(families.get(i%families.size())+(1+random.nextInt(254))+":"+ports.optInt(random.nextInt(ports.length())));
            if (endpoints.size()<32 && ipv6 && ipv6Prefixes.length()>0 && i%4==0) {
                String host = String.format(java.util.Locale.ROOT,"%02x",1+random.nextInt(254));
                endpoints.add("["+ipv6Prefixes.optString(random.nextInt(ipv6Prefixes.length()))+host+"]:"+ports.optInt(random.nextInt(ports.length())));
            }
        }
        List<Awg> routes = new ArrayList<>();
        String[] parts = saved.split("-",4);
        if (parts.length==4 && parts[0].equals("AWG") && (ipv6 || !parts[2].startsWith("["))
                && parts[3].matches("1280|1200|1100"))
            routes.add(new Awg(parts[2],parts[1],Integer.parseInt(parts[3])));
        for (String endpoint : endpoints) {
            Awg route = new Awg(endpoint,"QUIC",1280);
            if (!route.key().equals(saved)) routes.add(route);
        }
        return routes;
    }

    static List<Awg> alternatives(List<Awg> routes) {
        List<Awg> fallback = new ArrayList<>();
        for (int i=1;i<PRESETS.length && !routes.isEmpty();i++)
            fallback.add(new Awg(routes.get((i-1)%routes.size()).endpoint,PRESETS[i],1280));
        return fallback;
    }

    // Try different networks before revisiting another host of the same /24.
    static List<Awg> diversify(List<Awg> ranked) {
        LinkedHashSet<String> seen = new LinkedHashSet<>();
        List<Awg> first = new ArrayList<>(), rest = new ArrayList<>();
        for (Awg route : ranked) {
            String address = route.endpoint;
            String family = address.startsWith("[") ? "v6" : address.substring(0,address.lastIndexOf('.')+1);
            (seen.add(family) ? first : rest).add(route);
        }
        first.addAll(rest);
        return first;
    }

    private static void addEndpoint(LinkedHashSet<String> endpoints, String endpoint, boolean ipv6) {
        if (endpoint.isEmpty() || (!ipv6 && endpoint.startsWith("["))) return;
        endpoints.add(endpoint.endsWith(":0") ? withPort(endpoint,2408) : endpoint);
    }

    private static String withPort(String endpoint, int port) {
        int sep = endpoint.lastIndexOf(':');
        return endpoint.substring(0,sep+1)+port;
    }
}
