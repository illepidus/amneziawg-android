package org.amnezia.awg.controller;

import android.content.Context;
import android.net.ConnectivityManager;

import androidx.annotation.Nullable;

import org.amnezia.awg.config.Config;
import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.config.Peer;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

/** Owned by one backend activation. Only endpoint changes cross the updater boundary. */
public final class ControllerSession implements AutoCloseable {
    static final String TAG = "AWG/Controller";
    private static final Logger LOG = Logger.getLogger(TAG);

    public interface Updater {
        boolean apply(Peer peer, InetEndpoint numeric) throws Exception;
    }

    interface Client extends AutoCloseable {
        ControllerResponse request(String url) throws Exception;
        InetEndpoint resolve(InetEndpoint endpoint) throws Exception;
        @Override void close();
    }

    private final Map<Peer, Poll> polls = new LinkedHashMap<>();
    private final ScheduledThreadPoolExecutor tasks;
    private boolean started;
    private volatile boolean closed;

    public ControllerSession(final Context context, final Config config) {
        this(config, peer -> new ControllerClient(context.getSystemService(ConnectivityManager.class),
                config.getInterface().getKeyPair().getPublicKey(), peer.getPreSharedKey()));
    }

    ControllerSession(final Config config, final java.util.function.Function<Peer, Client> factory) {
        for (final Peer peer : config.getPeers()) {
            if (peer.getController().isPresent())
                polls.put(peer, new Poll(peer, factory.apply(peer)));
        }
        tasks = polls.isEmpty() ? null : new ScheduledThreadPoolExecutor(polls.size());
    }

    /** Fetch all managed peers concurrently before establishing the interface. */
    public Config prepare(final Config original) throws Exception {
        if (tasks == null)
            return original;
        final Map<Peer, Future<InetEndpoint>> pending = new LinkedHashMap<>();
        polls.forEach((peer, poll) -> pending.put(peer, tasks.submit(poll::initial)));
        final Config.Builder result = new Config.Builder().setInterface(original.getInterface());
        for (final Peer peer : original.getPeers()) {
            final Future<InetEndpoint> address = pending.get(peer);
            result.addPeer(address == null ? peer : peer.withNativeEndpoint(address.get()));
        }
        return result.build();
    }

    public synchronized void start(final Updater updater) {
        if (closed || started)
            return;
        started = true;
        polls.values().forEach(poll -> poll.schedule(updater, poll.applied == null ? 0 : poll.interval));
    }

    @Override public synchronized void close() {
        if (closed)
            return;
        closed = true;
        if (tasks != null) {
            tasks.shutdownNow();
            polls.values().forEach(poll -> poll.client.close());
            LOG.info("Polling stopped");
        }
    }

    final class Poll {
        private final Peer peer;
        private final Client client;
        private final InetEndpoint original;
        @Nullable private InetEndpoint applied;
        long interval = 15000;

        Poll(final Peer peer, final Client client) {
            this.peer = peer;
            this.client = client;
            original = peer.getEndpoint().get();
        }

        InetEndpoint desired() {
            try {
                final long begin = System.nanoTime();
                LOG.fine("Requesting controller configuration");
                final ControllerResponse response = client.request(peer.getController().get());
                interval = response.interval;
                LOG.fine("Response in " + TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - begin)
                        + " ms, next poll in " + interval + " ms");
                return response.endpoint == null ? original : response.endpoint;
            } catch (final Exception failure) {
                final Throwable cause = failure instanceof ExecutionException ? failure.getCause() : failure;
                LOG.warning("Using profile endpoint after " + cause.getClass().getSimpleName());
                return original;
            }
        }

        InetEndpoint initial() throws Exception {
            final InetEndpoint target = desired();
            try {
                final InetEndpoint numeric = client.resolve(target);
                applied = target;
                return numeric;
            } catch (final Exception failure) {
                if (original.equals(target))
                    throw failure;
                LOG.warning("Cannot resolve override, starting with profile endpoint");
                applied = original;
                return client.resolve(original);
            }
        }

        void schedule(final Updater updater, final long delay) {
            tasks.schedule(() -> {
                try {
                    refresh(updater);
                } finally {
                    synchronized (ControllerSession.this) {
                        if (!closed)
                            schedule(updater, interval);
                    }
                }
            }, delay, TimeUnit.MILLISECONDS);
        }

        void refresh(final Updater updater) {
            final InetEndpoint target = desired();
            if (closed || target.equals(applied) || Thread.currentThread().isInterrupted())
                return;
            try {
                final InetEndpoint numeric = client.resolve(target);
                synchronized (ControllerSession.this) {
                    if (closed)
                        return;
                    if (updater.apply(peer, numeric)) {
                        applied = target;
                        LOG.info(original.equals(target) ? "Restored profile endpoint" : "Applied endpoint override");
                    } else {
                        LOG.warning("Backend rejected endpoint, will retry");
                    }
                }
            } catch (final Exception failure) {
                LOG.warning("Endpoint update failed: " + failure.getClass().getSimpleName());
            }
        }
    }
}
