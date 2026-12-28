package org.amnezia.awg.controller;

import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.util.Log;

import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.crypto.Key;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.Proxy;
import java.net.URL;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.HttpsURLConnection;

/** One serial HTTP worker per peer, including when a platform DNS call outlives its deadline. */
final class ControllerClient implements ControllerSession.Client {
    private static final int TIMEOUT = 3000;
    private final ConnectivityManager connectivity;
    private final Key publicKey;
    private final Optional<Key> psk;
    private final ExecutorService worker = new ThreadPoolExecutor(1, 1, 0,
            TimeUnit.MILLISECONDS, new SynchronousQueue<>());
    private volatile HttpsURLConnection active;

    ControllerClient(final ConnectivityManager connectivity, final Key publicKey, final Optional<Key> psk) {
        this.connectivity = connectivity;
        this.publicKey = publicKey;
        this.psk = psk;
    }

    // Take a fresh snapshot for each operation. No process binding or persistent callbacks.
    @SuppressWarnings("deprecation")
    private Network physicalNetwork() throws IOException {
        Network best = null;
        int score = -1;
        for (final Network network : connectivity.getAllNetworks()) {
            final NetworkCapabilities caps = connectivity.getNetworkCapabilities(network);
            if (caps == null || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
                continue;
            final int rank = (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) ? 2 : 0)
                    + (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ? 0 : 1);
            if (rank > score) {
                best = network;
                score = rank;
            }
        }
        if (best == null)
            throw new IOException("No underlying network");
        return best;
    }

    @Override public InetEndpoint resolve(final InetEndpoint endpoint) throws Exception {
        if (endpoint.isResolved())
            return endpoint;
        final InetAddress[] addresses = physicalNetwork().getAllByName(endpoint.getHost());
        InetAddress selected = addresses[0];
        for (final InetAddress address : addresses) {
            if (address instanceof Inet4Address) {
                selected = address;
                break;
            }
        }
        return endpoint.resolvedTo(selected);
    }

    @Override public ControllerResponse request(final String url) throws Exception {
        final Future<ControllerResponse> result = worker.submit(() -> fetch(url));
        try {
            return result.get(TIMEOUT, TimeUnit.MILLISECONDS);
        } finally {
            if (result.cancel(true))
                disconnect();
        }
    }

    private ControllerResponse fetch(final String url) throws Exception {
        final HttpsURLConnection connection = (HttpsURLConnection)
                physicalNetwork().openConnection(new URL(url), Proxy.NO_PROXY);
        active = connection;
        try {
            if (Thread.currentThread().isInterrupted() || worker.isShutdown())
                throw new InterruptedException();
            connection.setUseCaches(false);
            connection.setRequestProperty("Cache-Control", "no-store, no-cache");
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(TIMEOUT);
            connection.setReadTimeout(TIMEOUT);
            ControllerAuth.sign(connection, publicKey, psk, System.currentTimeMillis() / 1000L);
            final int status = connection.getResponseCode();
            if (status != 200) {
                Log.w(ControllerSession.TAG, "HTTP " + status);
                throw new IOException();
            }
            try (InputStream input = connection.getInputStream()) {
                final byte[] buffer = new byte[4096];
                final ByteArrayOutputStream body = new ByteArrayOutputStream();
                int count;
                while ((count = input.read(buffer)) != -1) {
                    if (body.size() + count > 65536 || Thread.currentThread().isInterrupted())
                        throw new IOException();
                    body.write(buffer, 0, count);
                }
                return ControllerResponse.parse(StandardCharsets.UTF_8.newDecoder()
                        .decode(ByteBuffer.wrap(body.toByteArray())).toString());
            }
        } finally {
            active = null;
            connection.disconnect();
        }
    }

    private void disconnect() {
        final HttpsURLConnection connection = active;
        // disconnect() can block behind TLS setup. Never delay fallback or service teardown.
        if (connection != null)
            new Thread(connection::disconnect, "Controller disconnect").start();
    }

    @Override public void close() {
        worker.shutdownNow();
        disconnect();
    }
}
