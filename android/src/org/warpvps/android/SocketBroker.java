package org.warpvps.android;

import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.Network;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.system.Os;
import java.io.Closeable;
import java.io.FileDescriptor;
import java.io.IOException;
import java.util.UUID;

// Private socket-control protocol adapted from ByeByeRKN's Android usque integration.
final class SocketBroker implements Closeable {
    final String address = "warp-vps-" + UUID.randomUUID();
    private final LocalServerSocket server;
    private final VpnService service;
    private final ParcelFileDescriptor tun;
    private final Network network;
    private volatile boolean closed;

    SocketBroker(VpnService service, ParcelFileDescriptor tun, Network network) throws IOException {
        this.service = service;
        this.tun = tun;
        this.network = network;
        this.server = new LocalServerSocket(address);
        Thread listener = new Thread(this::serve, "warp-socket-control");
        listener.setDaemon(true);
        listener.start();
    }

    private void serve() {
        while (!closed) {
            try (LocalSocket socket = server.accept()) {
                if (socket.getPeerCredentials().getUid() != Process.myUid()) continue;
                socket.setSoTimeout(1500);
                int request = socket.getInputStream().read();
                FileDescriptor[] fds = socket.getAncillaryFileDescriptors();
                try {
                    if (request == 'T') {
                        socket.setFileDescriptorsForSend(new FileDescriptor[]{tun.getFileDescriptor()});
                        socket.getOutputStream().write(1);
                        socket.setFileDescriptorsForSend(null);
                    } else {
                        boolean ok = false;
                        if (request == 'P' && fds != null && fds.length == 1) {
                            try (ParcelFileDescriptor fd = ParcelFileDescriptor.dup(fds[0])) {
                                ok = service.protect(fd.getFd());
                                if (ok) network.bindSocket(fd.getFileDescriptor());
                            } catch (Exception error) {
                                ok = false;
                            }
                        }
                        socket.getOutputStream().write(ok ? 1 : 0);
                    }
                } finally {
                    if (fds != null) {
                        for (FileDescriptor fd : fds) {
                            try { Os.close(fd); } catch (Exception ignored) {}
                        }
                    }
                }
            } catch (IOException | RuntimeException error) {
                if (closed) return;
            }
        }
    }

    @Override public void close() {
        closed = true;
        try { server.close(); } catch (IOException ignored) {}
    }
}
