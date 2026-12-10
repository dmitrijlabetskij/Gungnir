package org.warpvps.android;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import org.json.JSONObject;

import java.io.Closeable;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.List;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

public final class WarpService extends VpnService {
    static final String STOP = "org.warpvps.android.STOP";
    static final String WARP_ONLY = "org.warpvps.android.WARP_ONLY";
    static final String PREFERENCES = "warp-vps";
    private static final String CHANNEL = "warp-vps-tunnel";
    private static final int NOTICE = 17;
    private static final String CONSUMER = "consumer-masque.cloudflareclient.com";
    private static final String TEAM = "zt-masque.cloudflareclient.com";

    static volatile String status = "Отключено";
    static volatile boolean requested;
    static volatile Access access;
    private volatile boolean warpOnly;
    private volatile String sessionLink;
    private volatile String sessionEngine;

    static final class Access {
        final int warpPort, probePort;
        final String password, engine;
        Access(int warpPort,int probePort,String password,String engine) {
            this.warpPort=warpPort; this.probePort=probePort; this.password=password; this.engine=engine;
        }
    }
    private final ScheduledThreadPoolExecutor executor = new ScheduledThreadPoolExecutor(1);
    private final AtomicInteger generation = new AtomicInteger();
    private ConnectivityManager connectivity;
    private NotificationManager notifications;
    private String appName;
    private SharedPreferences preferences;
    private Session session;
    private volatile Network selectedNetwork;
    private ConnectivityManager.NetworkCallback networks;
    private Network strategyNetwork;
    private String strategyEntry = "";
    private final EnumMap<Strategy, Double> strategyScores = new EnumMap<>(Strategy.class);

    private enum Strategy {
        H2_SPLIT(true, false, "tcp", CONSUMER, "HTTP/2 · TCP split"),
        H3(false, false, "", CONSUMER, "HTTP/3 · QUIC"),
        H3_V6(false, true, "", CONSUMER, "HTTP/3 · QUIC IPv6"),
        H3_SMALL(false, 443),
        H3_SMALL_V6(true, 443),
        H3_4443(false, 4443),
        H3_4443_V6(true, 4443),
        H2_RECORDS(true, false, "records", CONSUMER, "HTTP/2 · TLS records"),
        H2_CLOUDFLARE_SNI(true, false, "tcp", "www.cloudflare.com", "HTTP/2 · SNI cloudflare.com"),
        H2_V6(true, true, "tcp", CONSUMER, "HTTP/2 · IPv6"),
        H2_TEAM(true, false, "tcp", TEAM, "HTTP/2 · альтернативный SNI"),
        H2(true, false, "", CONSUMER, "HTTP/2"),
        H3_8443(false, 8443),
        H3_8443_V6(true, 8443),
        H3_500(false, 500),
        H3_500_V6(true, 500);

        final boolean http2, ipv6;
        final String split, sni, title;
        final int port;
        Strategy(boolean http2, boolean ipv6, String split, String sni, String title) {
            this(http2, ipv6, split, sni, title, 443);
        }
        Strategy(boolean ipv6, int port) {
            this(false, ipv6, "", CONSUMER, "HTTP/3 · QUIC " + (ipv6 ? "IPv6 " : "")
                    + (port == 443 ? "1200" : "UDP " + port), port);
        }
        Strategy(boolean http2, boolean ipv6, String split, String sni, String title, int port) {
            this.http2 = http2;
            this.ipv6 = ipv6;
            this.split = split;
            this.sni = sni;
            this.title = title;
            this.port = port;
        }
    }

    @Override public void onCreate() {
        super.onCreate();
        preferences = getSharedPreferences(PREFERENCES, MODE_PRIVATE);
        connectivity = getSystemService(ConnectivityManager.class);
        notifications = getSystemService(NotificationManager.class);
        appName = getApplicationInfo().loadLabel(getPackageManager()).toString();
        notifications.createNotificationChannel(new NotificationChannel(CHANNEL, "Туннель " + appName,
                NotificationManager.IMPORTANCE_LOW));
        executor.setRemoveOnCancelPolicy(true);
        networks = new ConnectivityManager.NetworkCallback() {
            @Override public void onAvailable(Network network) { networkChanged(); }
            @Override public void onLost(Network network) { networkChanged(); }
            @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) { networkChanged(); }
        };
        connectivity.registerNetworkCallback(new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), networks);
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && STOP.equals(intent.getAction())) {
            stopRequested();
        } else {
            requested = true;
            warpOnly = intent != null && WARP_ONLY.equals(intent.getAction());
            sessionLink = warpOnly ? "" : preferences.getString("vps", "");
            sessionEngine = preferences.getString("engine", Config.AUTO);
            status = "Подключение…";
            startForeground(NOTICE, notification(status));
            reconnect(0, 0);
        }
        return START_NOT_STICKY;
    }

    @Override public void onRevoke() { stopRequested(); }

    private void stopRequested() {
        requested = false;
        int attempt = generation.incrementAndGet();
        executor.execute(() -> {
            closeSession();
            // The user may have reconnected while the old session was stopping.
            if (generation.get() == attempt && !requested) {
                status = "Отключено";
                stopForeground(STOP_FOREGROUND_REMOVE);
                stopSelf();
            }
        });
    }

    @Override public void onDestroy() {
        connectivity.unregisterNetworkCallback(networks);
        requested = false;
        generation.incrementAndGet();
        executor.execute(this::closeSession);
        executor.setExecuteExistingDelayedTasksAfterShutdownPolicy(false);
        executor.shutdown();
        super.onDestroy();
    }

    private void networkChanged() {
        if (requested && !java.util.Objects.equals(selectedNetwork, underlyingNetwork())) {
            reconnect(900, 0);
        }
    }

    private Network underlyingNetwork() {
        Network best = null;
        int score = -1;
        for (Network network : connectivity.getAllNetworks()) {
            NetworkCapabilities caps = connectivity.getNetworkCapabilities(network);
            if (caps == null || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue;
            int candidate = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) ? 4 : 0;
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) candidate += 2;
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) candidate += 3;
            if (candidate > score) {
                best = network;
                score = candidate;
            }
        }
        return best;
    }

    private void reconnect(long delayMs, int failures) {
        if (!requested || executor.isShutdown()) return;
        int attempt = generation.incrementAndGet();
        executor.schedule(() -> connect(attempt, failures), delayMs, TimeUnit.MILLISECONDS);
    }

    private boolean current(int attempt) { return requested && generation.get() == attempt; }

    private void connect(int attempt, int failures) {
        if (!current(attempt)) return;
        closeSession();
        Network network = underlyingNetwork();
        selectedNetwork = network;
        if (network == null) {
            publish("Ожидание сети");
            return;
        }
        String vps = sessionLink;
        String engine;
        JSONObject profile;
        Store store = Store.open(this);
        org.json.JSONArray rules;
        File assets;
        String entryText;
        EntryProfile entry;
        try {
            entryText = store.entryUri();
            entry = entryText.isEmpty() ? null : EntryProfile.parse(entryText);
        } catch (IOException error) {
            publish(error.getMessage());
            return;
        } catch (Exception error) {
            publish("Проверьте профиль первичного сервера");
            return;
        }
        String transport = preferences.getString("masque-transport", "auto");
        if (entry != null && entry.tcpOnly && "h3".equals(transport)) {
            publish("Первичный сервер поддерживает только TCP. Выберите Авто или HTTP/2");
            return;
        }
        try {
            profile = Config.masque(preferences.getString("masque", ""));
            engine = warpOnly ? "MASQUE" : Config.engine(vps, sessionEngine);
            if (!warpOnly) Config.validate(vps, engine);
            Store.Routing routing=store.routing();
            rules = routing.rules;
            assets = routing.assets;
        } catch (Exception error) {
            publish("Проверьте профиль MASQUE, VPS и правила");
            return;
        }
        boolean warpWorked = false;
        try {
            Session candidate = new Session(network);
            session = candidate;
            String key = "strategy-" + network.getNetworkHandle();
            if (entry != null) {
                key += "-entry-" + java.util.UUID.nameUUIDFromBytes(entryText.getBytes(StandardCharsets.UTF_8));
                publish("Подключение к первичному серверу");
                candidate.startEntry(entry);
            }
            if (!network.equals(strategyNetwork) || !entryText.equals(strategyEntry)) {
                strategyNetwork = network;
                strategyEntry = entryText;
                strategyScores.clear();
            }
            List<Strategy> order = new ArrayList<>(Arrays.asList(Strategy.values()));
            NetworkCapabilities caps = connectivity.getNetworkCapabilities(network);
            if (entry != null) {
                order.remove(Strategy.H2);
                order.add(0, Strategy.H2);
                order.remove(Strategy.H3);
                order.add(1, Strategy.H3);
            } else if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                order.remove(Strategy.H2_CLOUDFLARE_SNI);
                order.add(0, Strategy.H2_CLOUDFLARE_SNI);
            }
            String saved = preferences.getString(key, "");
            order.sort((left, right) -> Double.compare(
                    strategyScores.getOrDefault(right, right.name().equals(saved) ? 1.0 : 0.0),
                    strategyScores.getOrDefault(left, left.name().equals(saved) ? 1.0 : 0.0)));
            LinkProperties links = connectivity.getLinkProperties(network);
            boolean ipv6Route = entry != null || links == null || links.getRoutes().stream().anyMatch(route ->
                    route.isDefaultRoute() && route.getDestination().getAddress() instanceof Inet6Address);
            for (Strategy strategy : order) {
                if (!current(attempt)) break;
                if (!candidate.entryRunning()) throw new IOException("Первичный сервер не запустился");
                if (("h2".equals(transport) && !strategy.http2) || ("h3".equals(transport) && strategy.http2)) continue;
                if (entry != null && entry.tcpOnly && !strategy.http2) continue;
                if (strategy.ipv6 && !ipv6Route) continue;
                String endpoint = "endpoint_" + (strategy.http2 ? "h2_" : "") + (strategy.ipv6 ? "v6" : "v4");
                if ((!strategy.http2 || strategy.ipv6) && profile.optString(endpoint).isEmpty()) continue;
                candidate.stopChildren();
                publish("Проверка " + strategy.title);
                boolean ready = false;
                boolean verified = false;
                long started = SystemClock.elapsedRealtime();
                try {
                    candidate.startMasque(profile, strategy);
                    long deadline = SystemClock.elapsedRealtime() + 5600;
                    while (current(attempt) && candidate.entryRunning() && candidate.masque.isAlive()
                            && SystemClock.elapsedRealtime() < deadline) {
                        if (Probe.check(candidate.warpPort, candidate.password, true)) {
                            ready = true;
                            break;
                        }
                        Thread.sleep(100);
                    }
                    if (!ready || !current(attempt)) continue;
                    warpWorked = true;
                    publish(warpOnly ? "Проверка системного VPN" : "Проверка VPS через " + engine);
                    candidate.startXray(vps,engine,rules,assets);
                    deadline = SystemClock.elapsedRealtime() + 6500;
                    while (current(attempt) && candidate.entryRunning() && candidate.xray.isAlive()
                            && SystemClock.elapsedRealtime() < deadline) {
                        if (Probe.check(candidate.probePort, candidate.password, false)) {
                            if (!current(attempt)) break;
                            verified = true;
                            preferences.edit().putString(key, strategy.name()).apply();
                            access = new Access(candidate.warpPort,candidate.probePort,candidate.password,engine);
                            publish("Подключено · " + engine + " · " + strategy.title);
                            monitor(attempt, candidate);
                            return;
                        }
                        Thread.sleep(130);
                    }
                } catch (IOException | RuntimeException error) {
                    // A candidate may fail during startup. The next one uses fresh local ports.
                } finally {
                    if (current(attempt)) {
                        double elapsed = (SystemClock.elapsedRealtime() - started) / 1000.0;
                        strategyScores.put(strategy, verified ? 1.0 + 1.0 / (1.0 + elapsed) : ready ? -0.5 : -1.0);
                    }
                }
            }
        } catch (Exception error) {
            if (current(attempt)) publish(entry == null ? "Ошибка запуска VPN или сетевых ядер"
                    : "Не удалось запустить VPN через первичный сервер");
            closeSession();
            return;
        }
        closeSession();
        if (current(attempt)) {
            publish(!warpWorked ? (entry == null ? "Стратегии MASQUE не подключились"
                    : "MASQUE не подключился через первичный сервер") :
                    warpOnly ? "MASQUE доступен, но системный VPN не запустился" : "MASQUE доступен, но VPS не ответил");
            long delay = Math.min(300_000, 30_000L << Math.min(failures, 4));
            reconnect(delay, failures + 1);
        }
    }

    private void monitor(int attempt, Session active) {
        executor.schedule(() -> {
            if (!current(attempt) || session != active) return;
            if (!active.entryRunning() || !active.masque.isAlive() || !active.xray.isAlive()
                    || (active.sing != null && !active.sing.isAlive())
                    || (active.direct != null && !active.direct.isAlive())
                    || !Probe.check(active.probePort, active.password, false)) {
                publish("Восстановление соединения…");
                reconnect(0, 0);
            } else {
                monitor(attempt, active);
            }
        }, 25, TimeUnit.SECONDS);
    }

    private Notification notification(String detail) {
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class),
                PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = PendingIntent.getService(this, 1, new Intent(this, WarpService.class).setAction(STOP),
                PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CHANNEL).setContentTitle(appName).setContentText(detail)
                .setSmallIcon(android.R.drawable.stat_sys_upload_done).setContentIntent(open)
                .setOngoing(true).addAction(0, "Отключить", stop).build();
    }

    private void publish(String detail) {
        if (!requested) return;
        status = detail;
        notifications.notify(NOTICE, notification(detail));
    }

    private void closeSession() {
        access = null;
        if (session != null) {
            session.close();
            session = null;
        }
    }

    private final class Session implements Closeable {
        final ParcelFileDescriptor tun;
        final SocketBroker broker;
        final File directory;
        final String password;
        java.lang.Process masque, xray, sing, direct, entryCore, entryDirect;
        final Network network;
        int warpPort, probePort, entryPort;

        Session(Network network) throws IOException {
            this.network = network;
            directory = new File(getCacheDir(), "vpn");
            if (!directory.exists() && !directory.mkdirs()) throw new IOException("VPN directory");
            byte[] random = new byte[24];
            new SecureRandom().nextBytes(random);
            password = android.util.Base64.encodeToString(random,
                    android.util.Base64.NO_WRAP | android.util.Base64.NO_PADDING | android.util.Base64.URL_SAFE);
            tun = new Builder().setSession(appName).setMtu(1280)
                    .addAddress("172.29.2.1", 30).addRoute("0.0.0.0", 0)
                    .addAddress("fd21:42:72::1", 126).addRoute("::", 0)
                    .addDnsServer("1.1.1.1").setUnderlyingNetworks(new Network[]{network}).establish();
            if (tun == null) throw new IOException("VPN interface");
            try {
                broker = new SocketBroker(WarpService.this, tun, network);
            } catch (IOException error) {
                tun.close();
                throw error;
            }
        }

        void startEntry(EntryProfile profile) throws IOException, org.json.JSONException {
            int physicalPort = port();
            entryDirect = startDirect(physicalPort);
            entryPort = port();
            File config = write("entry.json", profile.runtimeConfig(entryPort, physicalPort, password));
            List<String> args = Config.SING.equals(profile.engine)
                    ? Arrays.asList(binary("libwarp_sing.so"), "run", "-c", config.getAbsolutePath())
                    : Arrays.asList(binary("libwarp_xray.so"), "run", "-config", config.getAbsolutePath());
            entryCore = process(args).start();
        }

        boolean entryRunning() {
            return entryPort == 0 || (entryCore.isAlive() && entryDirect.isAlive());
        }

        void startMasque(JSONObject profile, Strategy strategy) throws IOException {
            warpPort = port();
            File file = write("masque.json", profile);
            List<String> args = new ArrayList<>(Arrays.asList(binary("libwarp_android.so"), "masque",
                    "@" + broker.address, "--config", file.getAbsolutePath(), "socks", "--bind", "127.0.0.1",
                    "--port", Integer.toString(warpPort), "--sni-address", strategy.sni,
                    "--connect-port", Integer.toString(strategy.port),
                    "--dns", "1.1.1.1", "--username", "warp", "--password", password,
                    "--always-reconnect", "--reconnect-delay", "3s"));
            if (strategy.http2) args.add("--http2");
            if (strategy.ipv6) args.add("--ipv6");
            if (strategy == Strategy.H3_SMALL || strategy == Strategy.H3_SMALL_V6) {
                args.addAll(Arrays.asList("--initial-packet-size", "1200"));
            }
            ProcessBuilder process = process(args);
            process.environment().put("WARP_TLS_SPLIT", strategy.split);
            if (entryPort != 0) {
                process.environment().put("GUNGNIR_ENTRY_SOCKS", "127.0.0.1:" + entryPort);
                process.environment().put("GUNGNIR_ENTRY_PASSWORD", password);
            }
            masque = process.start();
        }

        void startXray(String link,String engine,org.json.JSONArray rules,File assets) throws Exception {
            probePort = port();
            int singPort = 0, directPort = 0;
            if (Config.SING.equals(engine)) {
                singPort = port();
                File conf = write("sing-box.json",Config.sing(link,warpPort,singPort,password));
                sing = process(Arrays.asList(binary("libwarp_sing.so"),"run","-c",conf.getAbsolutePath())).start();
            }
            for (int i=0;i<rules.length();i++) {
                if (!"direct".equals(rules.getJSONObject(i).getString("action"))) continue;
                directPort=port();
                direct=startDirect(directPort);
                break;
            }
            File config = write("xray.json",Config.xray(link,warpPort,probePort,password,directPort,singPort,rules));
            ProcessBuilder xrayProcess=process(Arrays.asList(binary("libwarp_android.so"),"xray","@"+broker.address,
                    binary("libwarp_xray.so"),config.getAbsolutePath()));
            xrayProcess.environment().put("XRAY_LOCATION_ASSET",assets.getAbsolutePath());
            xray=xrayProcess.start();
        }

        private Process startDirect(int port) throws IOException, org.json.JSONException {
            LinkProperties links=connectivity.getLinkProperties(network);
            String dns=links!=null&&!links.getDnsServers().isEmpty()
                    ?links.getDnsServers().get(0).getHostAddress():"1.1.1.1";
            byte[] request = new JSONObject().put("Port",port).put("Password",password)
                    .put("DNS",dns).toString().getBytes(StandardCharsets.UTF_8);
            Process child=process(Arrays.asList(binary("libwarp_android.so"),"direct","@"+broker.address)).start();
            try (java.io.OutputStream stdin=child.getOutputStream()) {
                stdin.write(request);
            } catch (IOException error) {
                terminate(child);
                throw error;
            }
            return child;
        }

        void stopChildren() {
            terminate(xray);
            terminate(sing);
            terminate(direct);
            terminate(masque);
            xray = null;
            sing = null;
            direct = null;
            masque = null;
        }

        @Override public void close() {
            stopChildren();
            terminate(entryCore);
            terminate(entryDirect);
            broker.close();
            try { tun.close(); } catch (IOException ignored) {}
            new File(directory, "masque.json").delete();
            new File(directory, "xray.json").delete();
            new File(directory, "sing-box.json").delete();
            new File(directory, "entry.json").delete();
        }

        private File write(String name, JSONObject config) throws IOException {
            File file = new File(directory, name);
            try (FileOutputStream stream = new FileOutputStream(file)) {
                stream.write(config.toString().getBytes(StandardCharsets.UTF_8));
            }
            return file;
        }

        private String binary(String name) { return new File(getApplicationInfo().nativeLibraryDir, name).getAbsolutePath(); }

        private ProcessBuilder process(List<String> args) {
            return new ProcessBuilder(args).directory(directory)
                    .redirectOutput(new File("/dev/null")).redirectError(new File("/dev/null"));
        }
    }

    private static int port() throws IOException {
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            return socket.getLocalPort();
        }
    }

    private static void terminate(java.lang.Process child) {
        if (child == null) return;
        child.destroy();
        try {
            if (!child.waitFor(450, TimeUnit.MILLISECONDS)) child.destroyForcibly();
        } catch (InterruptedException error) {
            child.destroyForcibly();
            Thread.currentThread().interrupt();
        }
    }
}
