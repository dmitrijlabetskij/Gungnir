package org.warpvps.android;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.AssetManager;
import android.net.Uri;
import android.util.AtomicFile;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

final class Store {
    static final int FEED_LIMIT = 16 * 1024 * 1024;
    static final int DAT_LIMIT = 32 * 1024 * 1024;
    private static final String RELEASE = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/";
    private static final String RELEASE_RAW = "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/";
    private static final String RELEASE_MIRROR = "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/";
    private static final Object RULE_LOCK = new Object();
    static final String DEFAULT_PING = "https://connectivitycheck.gstatic.com/generate_204";
    static final String ENTRY_SELECTION = "warp-entry-selection";
    final SharedPreferences preferences;
    private final File directory;
    private final AssetManager packaged;
    private static Store shared;

    static synchronized Store open(Context context) {
        if(shared==null) shared=new Store(context.getApplicationContext());
        return shared;
    }

    private Store(Context context) {
        preferences = context.getSharedPreferences(WarpService.PREFERENCES, Context.MODE_PRIVATE);
        directory = context.getFilesDir();
        packaged = context.getAssets();
    }

    static final class Feed {
        final String id, name, url;
        Feed(String id, String name, String url) { this.id=id; this.name=name; this.url=url; }
    }

    static final class Node {
        final String uri, title, server;
        final boolean vps;
        Node(String uri, String title, String server, boolean vps) {
            this.uri=uri; this.title=title; this.server=server; this.vps=vps;
        }
    }

    synchronized List<Feed> feeds() throws Exception {
        JSONArray values = new JSONArray(preferences.getString("feeds", "[]"));
        List<Feed> result = new ArrayList<>();
        for (int i=0;i<values.length();i++) {
            JSONObject item = values.getJSONObject(i);
            result.add(new Feed(item.getString("id"), item.getString("name"), item.getString("url")));
        }
        return result;
    }

    synchronized Feed saveFeed(Feed original,String name,String url) throws Exception {
        if (name.isEmpty() || name.length()>80) throw new IOException("Введите имя подписки (до 80 символов)");
        checkURL(url);
        List<Feed> values=feeds();
        Feed value=new Feed(original==null?UUID.randomUUID().toString():original.id,name,url);
        JSONArray array=new JSONArray();
        boolean replaced=false;
        for (Feed old:values) {
            if (old.id.equals(value.id)) { array.put(json(value)); replaced=true; }
            else array.put(json(old));
        }
        if (!replaced) {
            if (values.size()>=64) throw new IOException("Достигнут лимит подписок");
            array.put(json(value));
        }
        if (!preferences.edit().putString("feeds",array.toString()).commit()) throw new IOException("Не удалось сохранить подписку");
        if (original!=null && !original.url.equals(url)) new AtomicFile(cache(value)).delete();
        return value;
    }

    synchronized void removeFeed(Feed value) throws Exception {
        JSONArray array=new JSONArray();
        for (Feed old:feeds()) if (!old.id.equals(value.id)) array.put(json(old));
        if (!preferences.edit().putString("feeds",array.toString()).commit()) throw new IOException("Не удалось удалить подписку");
        new AtomicFile(cache(value)).delete();
    }

    private static JSONObject json(Feed f) throws Exception {
        return new JSONObject().put("id",f.id).put("name",f.name).put("url",f.url);
    }

    private File cache(Feed f) { return new File(directory,"feed-"+f.id+".json"); }

    synchronized List<Node> cached(Feed f) throws Exception {
        JSONArray links = cachedLinks(f);
        List<Node> nodes = new ArrayList<>(links.length());
        for (int i=0;i<links.length();i++) nodes.add(parseSubscriptionNode(links.getString(i)));
        return nodes;
    }

    private JSONArray cachedLinks(Feed f) throws Exception {
        File file=cache(f);
        try (FileInputStream input=new AtomicFile(file).openRead()) {
            JSONObject saved=new JSONObject(new String(read(input,FEED_LIMIT+65536),StandardCharsets.UTF_8));
            return f.url.equals(saved.getString("url")) ? saved.getJSONArray("nodes") : new JSONArray();
        } catch (FileNotFoundException empty) {
            return new JSONArray();
        }
    }

    synchronized void selectEntry(Feed feed, Node node) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        JSONObject selection = new JSONObject().put("feed", feed.id)
                .put("node", entryKey(node.uri, digest)).put("title", node.title);
        resolveEntry(selection);
        if (!preferences.edit().putString(ENTRY_SELECTION, selection.toString())
                .remove(EntryProfile.PREFERENCE).commit()) throw new IOException("Не удалось сохранить выбор сервера");
    }

    synchronized String entryUri() throws Exception {
        String selection = preferences.getString(ENTRY_SELECTION, "");
        if (!selection.isEmpty()) return resolveEntry(new JSONObject(selection));
        if (!preferences.getString(EntryProfile.PREFERENCE, "").isEmpty()) {
            throw new IOException("Выберите первичный сервер из подписки или отключите его в настройках");
        }
        return "";
    }

    private String resolveEntry(JSONObject selection) throws Exception {
        String feedId = selection.getString("feed");
        String key = selection.getString("node");
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        for (Feed feed : feeds()) {
            if (!feedId.equals(feed.id)) continue;
            JSONArray links = cachedLinks(feed);
            for (int i=0;i<links.length();i++) {
                String link = links.getString(i);
                if (key.equals(entryKey(link, digest))) return link;
            }
            break;
        }
        throw new IOException("Первичного сервера больше нет в подписке. Выберите другой или отключите его");
    }

    private static String entryKey(String link, MessageDigest digest) {
        return Base64.encodeToString(digest.digest(withoutFragment(link).getBytes(StandardCharsets.UTF_8)),
                Base64.NO_PADDING | Base64.NO_WRAP | Base64.URL_SAFE);
    }

    private static String withoutFragment(String link) {
        int marker = link.indexOf('#');
        return marker < 0 ? link : link.substring(0, marker);
    }

    List<Node> update(Feed f, NativeTools tools, WarpService.Access access, boolean viaWarp) throws Exception {
        if (access==null) throw new IOException("Подключите VPN или запустите WARP без VPS");
        byte[] response=tools.fetch(f.url,viaWarp?access.warpPort:access.probePort,access.password,FEED_LIMIT);
        List<Node> nodes=parseFeed(response);
        synchronized (this) {
            boolean current=false;
            for (Feed saved:feeds()) if (f.id.equals(saved.id)&&f.url.equals(saved.url)) current=true;
            if (!current) throw new IOException("Подписка изменилась во время загрузки");
            JSONArray links=new JSONArray();
            for(Node node:nodes) links.put(node.uri);
            byte[] data=new JSONObject().put("url",f.url).put("nodes",links).toString().getBytes(StandardCharsets.UTF_8);
            if(data.length>FEED_LIMIT+65536) throw new IOException("Список подписки слишком большой");
            write(cache(f),data);
        }
        return nodes;
    }

    static List<Node> parseFeed(byte[] response) throws Exception {
        String text=new String(response,StandardCharsets.UTF_8).trim();
        if (text.startsWith("\ufeff")) text=text.substring(1).trim();
        if (!text.contains("://")) {
            try { text=new String(Base64.decode(text,Base64.DEFAULT),StandardCharsets.UTF_8); }
            catch (IllegalArgumentException ex) { text=new String(Base64.decode(text,Base64.URL_SAFE),StandardCharsets.UTF_8); }
        }
        if (text.startsWith("\ufeff")) text=text.substring(1);
        List<Node> nodes=new ArrayList<>();
        Set<String> seen=new HashSet<>();
        for(String row:text.split("\\r?\\n")) {
            String uri=row.trim();
            if(uri.isEmpty() || uri.startsWith("#")) continue;
            try {
                Node node=parseSubscriptionNode(uri);
                if(seen.add(withoutFragment(uri))) nodes.add(node);
            } catch (Exception ignored) {}
            if(nodes.size()>10000) throw new IOException("Подписка содержит больше 10 000 серверов");
        }
        if(nodes.isEmpty()) throw new IOException("Подписка не содержит поддерживаемых профилей");
        return nodes;
    }

    static Node parseNode(String link) throws Exception {
        checkNodeLink(link);
        Config.validate(link,Config.AUTO);
        Uri uri=Uri.parse(link);
        String host=Config.host(uri);
        String server=(host.contains(":")?"["+host+"]":host)+":"+(uri.getPort()<0?443:uri.getPort());
        return node(link, uri.getFragment(), server, true);
    }

    private static Node parseSubscriptionNode(String link) throws Exception {
        Uri uri = Uri.parse(link);
        String scheme = uri.getScheme();
        if (scheme == null || !link.startsWith(scheme + "://")) throw new IOException("Некорректная ссылка сервера");
        if ("vless".equalsIgnoreCase(scheme) || "hy2".equalsIgnoreCase(scheme) || "hysteria2".equalsIgnoreCase(scheme)) {
            return parseNode(link);
        }
        checkNodeLink(link);
        EntryProfile profile = EntryProfile.parse(link);
        return node(link, profile.displayName(uri), profile.serverAddress(), false);
    }

    private static void checkNodeLink(String link) throws IOException {
        if (!link.contains("://") || link.length()>16384 || link.matches("(?s).*[\\p{Cntrl}].*")) {
            throw new IOException("Некорректная ссылка сервера");
        }
    }

    private static Node node(String link, String label, String server, boolean vps) {
        if(label!=null) label=label.replaceAll("[\\p{Cntrl}\\p{Cf}]","").trim();
        if(label!=null && label.length()>120) label=label.substring(0,120);
        return new Node(link,label==null||label.isEmpty()?server:label,server,vps);
    }

    JSONArray rules() throws Exception { return new JSONArray(preferences.getString("rules","[]")); }

    void saveRules(JSONArray rules) throws Exception {
        if(rules.length()>64) throw new IOException("Достигнут лимит правил");
        synchronized (RULE_LOCK) {
            Set<String> sites=null, addresses=null, remote=new HashSet<>();
            long total=0;
            for(int i=0;i<rules.length();i++) {
                JSONObject rule=rules.getJSONObject(i);
                String kind=rule.getString("kind"), value=rule.getString("value");
                if("geosite".equals(kind) && sites==null) sites=names(assets(),kind);
                if("geoip".equals(kind) && addresses==null) addresses=names(assets(),kind);
                if(("geosite".equals(kind)&&!sites.contains(value))||("geoip".equals(kind)&&!addresses.contains(value)))
                    throw new IOException("Список отсутствует в текущем каталоге");
                if("remote".equals(kind)) {
                    String id=rule.getString("id");
                    remote.add(id);
                    total+=remoteFile(id).length();
                }
            }
            if(total>RemoteRules.LIMIT) throw new IOException("Общий размер наборов превышает 16 МиБ");
            JSONArray previous=rules();
            if(!preferences.edit().putString("rules",rules.toString()).commit()) throw new IOException("Не удалось сохранить правила");
            for(int i=0;i<previous.length();i++) {
                JSONObject old=previous.getJSONObject(i);
                if("remote".equals(old.getString("kind")) && !remote.contains(old.getString("id")))
                    new AtomicFile(remoteFile(old.getString("id"))).delete();
            }
        }
    }

    private File remoteFile(String id) { return new File(directory,"rule-"+id+".json"); }

    void updateRemote(String name,String url,String action,JSONObject original,
                      NativeTools tools,WarpService.Access access) throws Exception {
        if(name.isEmpty() || name.length()>80) throw new IOException("Введите название набора (до 80 символов)");
        url=RemoteRules.url(url);
        byte[] source=tools.fetch(url,access==null?0:access.probePort,access==null?"":access.password,RemoteRules.LIMIT);
        byte[] matches=tools.remoteRules(source).toString().getBytes(StandardCharsets.UTF_8);
        if(matches.length>RemoteRules.LIMIT) throw new IOException("Набор правил превышает 16 МиБ");
        String id=UUID.randomUUID().toString();
        JSONObject next=new JSONObject().put("kind","remote").put("id",id)
                .put("value",name).put("url",url).put("action",action);
        synchronized (RULE_LOCK) {
            JSONArray all=rules();
            if(original==null) all.put(next);
            else {
                int position=0;
                while(position<all.length() && !original.getString("id").equals(all.getJSONObject(position).optString("id"))) position++;
                if(position==all.length()) throw new IOException("Набор правил изменился во время загрузки");
                next.put("action",all.getJSONObject(position).getString("action"));
                all.put(position,next);
            }
            write(remoteFile(id),matches);
            try { saveRules(all); }
            catch(Exception error) { new AtomicFile(remoteFile(id)).delete(); throw error; }
        }
    }

    static final class Routing {
        final File assets;
        final JSONArray rules;
        Routing(File assets,JSONArray rules) { this.assets=assets; this.rules=rules; }
    }

    Routing routing() throws Exception {
        synchronized (RULE_LOCK) {
            JSONArray all=rules();
            for(int i=0;i<all.length();i++) {
                JSONObject rule=all.getJSONObject(i);
                if(!"remote".equals(rule.getString("kind"))) continue;
                try(FileInputStream input=new AtomicFile(remoteFile(rule.getString("id"))).openRead()) {
                    rule.put("matches",new JSONObject(new String(read(input,RemoteRules.LIMIT),StandardCharsets.UTF_8)));
                }
            }
            return new Routing(assets(),all);
        }
    }

    synchronized File assets() throws IOException {
        String id=preferences.getString("catalog","");
        File assets=new File(directory,id.isEmpty()?"empty-rules":id);
        if(!assets.isDirectory() && !assets.mkdirs()) throw new IOException("Хранилище правил недоступно");
        return assets;
    }

    JSONArray list(String kind) throws Exception {
        return index(assets(),kind);
    }

    private JSONArray index(File folder,String kind) throws Exception {
        try (FileInputStream input=new FileInputStream(new File(folder,kind+".json"))) {
            return new JSONArray(new String(read(input,1<<20),StandardCharsets.UTF_8));
        }
    }

    private Set<String> names(File folder,String kind) throws Exception {
        JSONArray array=index(folder,kind);
        Set<String> names=new HashSet<>();
        for(int i=0;i<array.length();i++) names.add(array.getString(i));
        return names;
    }

    void updateCatalog(NativeTools tools,WarpService.Access access,boolean direct,boolean warp) throws Exception {
        if (!direct && access==null) throw new IOException("Сначала подключите VPN или запустите WARP");
        int port=direct?0:warp?access.warpPort:access.probePort;
        String password=direct?"":access.password;
        installCatalog(tools,false,kind->{
            IOException failure=null;
            for(String release:new String[]{RELEASE_RAW,RELEASE,RELEASE_MIRROR}) {
                try { return tools.fetch(release+kind+".dat",port,password,DAT_LIMIT); }
                catch(IOException error) { failure=error; }
            }
            throw new IOException(kind+".dat · "+failure.getMessage(),failure);
        });
    }

    void ensureCatalog(NativeTools tools) throws Exception {
        if(!preferences.getString("catalog","").isEmpty()) return;
        installCatalog(tools,true,kind->{
            try(InputStream input=packaged.open("loyalsoldier/"+kind+".dat")) { return read(input,DAT_LIMIT); }
        });
    }

    private interface CatalogSource { byte[] read(String kind) throws Exception; }

    private void installCatalog(NativeTools tools,boolean fallback,CatalogSource source) throws Exception {
        File folder=new File(directory,"catalog-"+UUID.randomUUID());
        if (!folder.mkdir()) throw new IOException("Хранилище правил недоступно");
        boolean keep=false;
        try {
            for(String kind:new String[]{"geosite","geoip"}) {
                byte[] data=source.read(kind);
                JSONArray names=tools.catalog(data);
                write(new File(folder,kind+".dat"),data);
                write(new File(folder,kind+".json"),names.toString().getBytes(StandardCharsets.UTF_8));
            }
            Set<String> sites=names(folder,"geosite"), addresses=names(folder,"geoip");
            synchronized (RULE_LOCK) {
                if(fallback && !preferences.getString("catalog","").isEmpty()) return;
                JSONArray rules=rules();
                for(int i=0;i<rules.length();i++) {
                    JSONObject rule=rules.getJSONObject(i);
                    String kind=rule.getString("kind"), value=rule.getString("value");
                    if(("geosite".equals(kind)&&!sites.contains(value))||("geoip".equals(kind)&&!addresses.contains(value)))
                        throw new IOException("В новом каталоге отсутствует выбранный список");
                }
                String older=preferences.getString("previous-catalog","");
                if(!preferences.edit().putString("catalog",folder.getName())
                        .putString("previous-catalog",preferences.getString("catalog","")).commit())
                    throw new IOException("Не удалось сохранить каталог");
                keep=true;
                if(older.startsWith("catalog-")) deleteTree(new File(directory,older));
            }
        } finally {
            if(!keep) deleteTree(folder);
        }
    }

    static void checkURL(String url) throws IOException {
        Uri uri=Uri.parse(url);
        if(url.length()>8192 || (!"http".equals(uri.getScheme())&&!"https".equals(uri.getScheme()))
                || uri.getHost()==null || uri.getUserInfo()!=null || url.matches("(?s).*[\\p{Cntrl}\\s].*")) {
            throw new IOException("Укажите URL HTTP(S)");
        }
    }

    static void write(File file,byte[] data) throws IOException {
        AtomicFile target=new AtomicFile(file);
        FileOutputStream output=target.startWrite();
        try { output.write(data); target.finishWrite(output); }
        catch(IOException error) { target.failWrite(output); throw error; }
    }

    static byte[] read(InputStream input,int limit) throws IOException {
        return read(input,limit,Long.MAX_VALUE);
    }

    static byte[] read(InputStream input,int limit,long deadline) throws IOException {
        ByteArrayOutputStream output=new ByteArrayOutputStream();
        byte[] buf=new byte[16384];
        for(int size;(size=input.read(buf))!=-1;) {
            if(output.size()+size>limit) throw new IOException("Получен слишком большой файл");
            if(deadline!=Long.MAX_VALUE && android.os.SystemClock.elapsedRealtime()>deadline)
                throw new IOException("Истекло время ожидания загрузки");
            output.write(buf,0,size);
        }
        return output.toByteArray();
    }

    private static void deleteTree(File directory) {
        File[] files=directory.listFiles();
        if(files!=null) for(File file:files) file.delete();
        directory.delete();
    }
}
