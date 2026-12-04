package org.warpvps.android;

import android.net.Uri;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

final class RemoteRules {
    static final int LIMIT = 16 * 1024 * 1024;
    private static final String[] FIELDS = {"domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr"};
    private RemoteRules() {}

    static String url(String value) throws IOException {
        Store.checkURL(value);
        Uri uri=Uri.parse(value);
        if(!"https".equals(uri.getScheme())) throw new IOException("Для набора правил нужен URL HTTPS");
        if(!"github.com".equalsIgnoreCase(uri.getHost())) return value;
        List<String> path=uri.getPathSegments();
        if(path.size()<5 || !"blob".equals(path.get(2)))
            throw new IOException("Укажите ссылку GitHub на файл .json или .srs");
        Uri.Builder raw=new Uri.Builder().scheme("https").authority("raw.githubusercontent.com");
        for(int i=0;i<path.size();i++) if(i!=2) raw.appendPath(path.get(i));
        return raw.build().toString();
    }

    static JSONObject parse(byte[] source) throws Exception {
        String text=new String(source,StandardCharsets.UTF_8);
        if(text.startsWith("\ufeff")) text=text.substring(1);
        JSONObject data=new JSONObject(text);
        if(data.optInt("version",0)<1 || data.optInt("version",0)>5)
            throw new IOException("Неподдерживаемая версия набора правил sing-box");
        JSONArray rules=data.getJSONArray("rules");
        Set<String> domains=new LinkedHashSet<>(), addresses=new LinkedHashSet<>();
        for(int i=0;i<rules.length();i++) {
            JSONObject rule=rules.getJSONObject(i);
            for(Iterator<String> keys=rule.keys();keys.hasNext();) {
                String key=keys.next();
                if(("type".equals(key) && "default".equals(rule.optString(key))) ||
                        ("invert".equals(key) && Boolean.FALSE.equals(rule.get(key)))) continue;
                boolean supported=false;
                for(String field:FIELDS) if(field.equals(key)) supported=true;
                if(!supported) throw new IOException("Поддерживаются наборы с доменами, регулярными выражениями и CIDR");
            }
            for(String field:FIELDS) {
                if(!rule.has(field)) continue;
                Object value=rule.get(field);
                JSONArray values=value instanceof JSONArray?(JSONArray)value:new JSONArray().put(value);
                for(int j=0;j<values.length();j++) {
                    if(!(values.get(j) instanceof String)) throw new IOException("Некорректное значение в наборе правил");
                    String item=values.getString(j);
                    if(item.trim().isEmpty() || item.length()>2048) throw new IOException("Некорректное значение в наборе правил");
                    switch(field) {
                        case "domain": domains.add("full:"+item); break;
                        case "domain_suffix":
                            if(item.startsWith("."))
                                domains.add("regexp:"+escape(item)+"$");
                            else domains.add("domain:"+item);
                            break;
                        case "domain_keyword": domains.add("keyword:"+item); break;
                        case "domain_regex": domains.add("regexp:"+item); break;
                        case "ip_cidr":
                            if(!item.matches("[0-9A-Fa-f:.]+(?:/[0-9]{1,3})?"))
                                throw new IOException("Некорректный IP или CIDR в наборе правил");
                            addresses.add(item);
                            break;
                        default: throw new AssertionError(field);
                    }
                }
            }
        }
        if(domains.isEmpty() && addresses.isEmpty()) throw new IOException("Набор правил пуст");
        return new JSONObject().put("domain",new JSONArray(new ArrayList<>(domains)))
                .put("ip",new JSONArray(new ArrayList<>(addresses)));
    }

    private static String escape(String text) {
        StringBuilder escaped=new StringBuilder(text.length());
        for(int i=0;i<text.length();i++) {
            char character=text.charAt(i);
            if("\\.^$|?*+()[]{}".indexOf(character)>=0) escaped.append('\\');
            escaped.append(character);
        }
        return escaped.toString();
    }
}
