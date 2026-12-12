package org.warpvps.android;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.ByteArrayOutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

import android.os.SystemClock;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

final class Probe {
    private static final String HOST = "1.1.1.1";

    private static final ScheduledThreadPoolExecutor timers = new ScheduledThreadPoolExecutor(1, task -> {
        Thread thread = new Thread(task, "probe-deadlines");
        thread.setDaemon(true);
        return thread;
    });
    static { timers.setRemoveOnCancelPolicy(true); }

    static boolean check(int port, String password, boolean requireWarp, long deadline) {
        long remaining = deadline - SystemClock.elapsedRealtime();
        if (remaining <= 0) return false;
        // SO_TIMEOUT restarts on every read. Close the underlying socket even
        // if SOCKS, TLS or a trickling HTTP response is still in progress.
        Socket proxy = new Socket();
        ScheduledFuture<?> timer = timers.schedule(() -> {
            try { proxy.close(); } catch (IOException ignored) {}
        }, remaining, TimeUnit.MILLISECONDS);
        try {
            return request(proxy, port, password, requireWarp) && SystemClock.elapsedRealtime() < deadline;
        } finally {
            timer.cancel(false);
        }
    }

    static boolean checkActive(int port, String password) {
        return request(new Socket(), port, password, false);
    }

    private static boolean request(Socket socket, int port, String password, boolean requireWarp) {
        String stage = "startup";
        try (Socket proxy = socket) {
            proxy.connect(new InetSocketAddress("127.0.0.1", port), 1200);
            stage = "SOCKS auth";
            proxy.setSoTimeout(2500);
            DataInputStream input = new DataInputStream(proxy.getInputStream());
            proxy.getOutputStream().write(new byte[]{5, 1, 2});
            if (input.readUnsignedByte() != 5 || input.readUnsignedByte() != 2) return false;
            byte[] secret = password.getBytes(StandardCharsets.US_ASCII);
            proxy.getOutputStream().write(new byte[]{1, 4, 'w', 'a', 'r', 'p', (byte) secret.length});
            proxy.getOutputStream().write(secret);
            if (input.readUnsignedByte() != 1 || input.readUnsignedByte() != 0) return false;
            stage = "SOCKS connect";
            proxy.getOutputStream().write(new byte[]{5, 1, 0, 1, 1, 1, 1, 1, 1, (byte) 187});
            if (input.readUnsignedByte() != 5 || input.readUnsignedByte() != 0) return false;
            input.readUnsignedByte();
            int type = input.readUnsignedByte();
            int size = type == 1 ? 4 : type == 4 ? 16 : type == 3 ? input.readUnsignedByte() : -1;
            if (size < 0) return false;
            input.readFully(new byte[size + 2]);
            stage = "TLS";
            SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
            try (SSLSocket tls = (SSLSocket) factory.createSocket(proxy, HOST, 443, false)) {
                SSLParameters parameters = tls.getSSLParameters();
                parameters.setEndpointIdentificationAlgorithm("HTTPS");
                tls.setSSLParameters(parameters);
                tls.startHandshake();
                stage = "trace";
                tls.getOutputStream().write(("GET /cdn-cgi/trace HTTP/1.1\r\nHost: " + HOST +
                        "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                ByteArrayOutputStream response = new ByteArrayOutputStream();
                byte[] chunk = new byte[1024];
                long deadline = SystemClock.elapsedRealtime() + 3000;
                while (response.size() < 16384 && SystemClock.elapsedRealtime() < deadline) {
                    int received = tls.getInputStream().read(chunk, 0, Math.min(chunk.length, 16384 - response.size()));
                    if (received == -1) break;
                    response.write(chunk, 0, received);
                    String text = response.toString("UTF-8");
                    if (text.startsWith("HTTP/1.1 200 ") || text.startsWith("HTTP/1.0 200 ")) {
                        if (!requireWarp || text.contains("warp=on\n") || text.contains("warp=plus\n")) {
                            return true;
                        }
                    }
                }
            }
        } catch (IOException | RuntimeException error) {
            if (requireWarp && !stage.equals("startup"))
                android.util.Log.i("Gungnir",stage+" "+error.getClass().getSimpleName());
            return false;
        }
        if (requireWarp) android.util.Log.i("Gungnir","trace unverified");
        return false;
    }

    private Probe() {}
}
