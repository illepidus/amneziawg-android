package org.amnezia.awg.controller;

import org.amnezia.awg.config.BadConfigException;
import org.amnezia.awg.config.Config;
import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.config.Peer;
import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.*;

public class ControllerTest {
    private static final String URL = "https://controller.example:443/v1/config?q=a=b";
    private static final String ORIGINAL = "192.0.2.1:51820";
    private static final String OTHER = "192.0.2.2:51820";
    private static final String INTERVAL = "\"poll_interval_millis\":";

    private static Config parse(String text) throws Exception {
        return Config.parse(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)));
    }

    private Config plain() throws Exception {
        return Config.parse(getClass().getResourceAsStream("/working.conf"));
    }

    private Config managed() throws Exception {
        return parse(plain().toAwgQuickString() + "Controller = " + URL + "\n");
    }

    private static ControllerResponse response(String endpoint, long millis) throws Exception {
        String value = endpoint == null ? "null" : "\"" + endpoint + "\"";
        return ControllerResponse.parse("{\"endpoint\":" + value + "," + INTERVAL + millis
                + ",\"ignored\":[{\"dns\":23}]}");
    }

    @Test public void profileRoundTripAndNativeIsolation() throws Exception {
        Config config = managed();
        assertEquals(URL, config.getPeers().get(0).getController().get());
        Config reloaded = parse(config.toAwgQuickString());
        assertEquals(config.toAwgQuickString(), reloaded.toAwgQuickString());
        assertEquals(config.getPeers(), reloaded.getPeers());
        assertEquals(config.getPeers().hashCode(), reloaded.getPeers().hashCode());
        Config changed = parse(config.toAwgQuickString().replace("/v1/", "/v2/"));
        // Share the interface so only the peer contributes to inequality.
        assertNotEquals(config, new Config.Builder().setInterface(config.getInterface())
                .addPeers(changed.getPeers()).build());
        assertNotEquals(config.getPeers(), plain().getPeers());
        assertEquals(plain().toAwgQuickString(), config.toAwgQuickString(false));
        assertEquals(plain().toAwgUserspaceString(), config.toAwgUserspaceString());
    }

    @Test public void ordinaryProfilesBypassController() throws Exception {
        Config config = plain();
        try (ControllerSession session = new ControllerSession(config, ignored -> {
            throw new AssertionError();
        })) {
            assertSame(config, session.prepare(config));
            assertEquals(config.toAwgQuickString(), parse(config.toAwgQuickString()).toAwgQuickString());
        }
    }

    @Test public void rejectInvalidUrlsAndMissingFallback() throws Exception {
        String text = plain().toAwgQuickString();
        for (String invalid : Arrays.asList("", "http://example.org", "https:///x", "https://host:0",
                "https://host:65536", "https://bad url", "https://user@host", "ftp://host"))
            assertThrows(BadConfigException.class, () -> parse(text + "Controller = " + invalid));
        assertThrows(BadConfigException.class, () -> parse(text.replace("Endpoint = " + ORIGINAL, "")
                + "Controller = " + URL));
    }

    @Test public void strictProtocol() throws Exception {
        assertNull(response(null, 1).endpoint);
        assertEquals(5000, response(null, 1).interval);
        assertEquals("ru2.example:3472", response("ru2.example:3472", 15000).endpoint.toString());
        assertEquals(3472, response("[2001:db8::1]:3472", 15000).endpoint.getPort());
        for (String invalid : Arrays.asList("{}", "null", "[]", "{\"endpoint\":null}",
                "{" + INTERVAL + "15000}", "{endpoint:null," + INTERVAL + "5000}",
                "{\"endpoint\":null," + INTERVAL + "5000} trailing"))
            assertThrows(Exception.class, () -> ControllerResponse.parse(invalid));
        for (String invalid : Arrays.asList("null", "false", "-1", "0", "1.5", "\"5000\"", "9223372036854775808"))
            assertThrows(Exception.class, () -> ControllerResponse.parse("{\"endpoint\":null," + INTERVAL + invalid + "}"));
        for (String invalid : Arrays.asList("false", "42", "\"\"", "\"host\"", "\"host:0\"",
                "\"user@host:80\"", "\"host:65536\"", "\"host:12/abc\""))
            assertThrows(Exception.class, () -> ControllerResponse.parse("{\"endpoint\":" + invalid + "," + INTERVAL + "5000}"));
    }

    private static class Fake implements ControllerSession.Client {
        ControllerResponse reply;
        boolean closed;
        @Override public ControllerResponse request(String url) throws Exception {
            if (reply == null)
                throw new IOException();
            return reply;
        }
        @Override public InetEndpoint resolve(InetEndpoint ep) { return ep; }
        @Override public void close() { closed = true; }
    }

    @Test public void initialOverrideOnlyAffectsManagedPeer() throws Exception {
        Config source = managed();
        Peer other = new Peer.Builder().setPublicKey(org.amnezia.awg.crypto.Key.fromHex("01".repeat(32)))
                .parseEndpoint("192.0.2.3:1234").build();
        Config both = new Config.Builder().setInterface(source.getInterface()).addPeers(source.getPeers()).addPeer(other).build();
        Fake fake = new Fake();
        fake.reply = response(OTHER, 5000);
        try (ControllerSession session = new ControllerSession(both, ignored -> fake)) {
            Config effective = session.prepare(both);
            assertEquals(OTHER, effective.getPeers().get(0).getEndpoint().get().toString());
            assertSame(other, effective.getPeers().get(1));
            assertEquals(ORIGINAL, both.getPeers().get(0).getEndpoint().get().toString());
            assertFalse(effective.toAwgQuickString().contains(URL));
        }
    }

    @Test public void pollingFallbackRetryAndInterval() throws Exception {
        Fake fake = new Fake();
        Config config = managed();
        List<String> changes = new ArrayList<>();
        ControllerSession.Updater updater = (peer, address) -> changes.add(address.toString());
        try (ControllerSession session = new ControllerSession(config, ignored -> fake)) {
            ControllerSession.Poll poll = session.new Poll(config.getPeers().get(0), fake);
            assertEquals(ORIGINAL, poll.initial().toString());
            assertEquals(15000, poll.interval);
            fake.reply = response(ORIGINAL, 7000);
            poll.refresh(updater);
            assertEquals(7000, poll.interval);
            fake.reply = response(OTHER, 8000);
            poll.refresh((peer, address) -> false);
            poll.refresh(updater);
            fake.reply = response(OTHER, 9000);
            poll.refresh(updater);
            fake.reply = null;
            poll.refresh(updater);
            poll.refresh(updater);
            assertEquals(9000, poll.interval);
            assertEquals(Arrays.asList(OTHER, ORIGINAL), changes);
            for (String fallback : new String[]{null, ORIGINAL}) {
                fake.reply = response(OTHER, 9000);
                poll.refresh(updater);
                fake.reply = response(fallback, 9000);
                poll.refresh(updater);
            }
            assertEquals(Arrays.asList(OTHER, ORIGINAL, OTHER, ORIGINAL, OTHER, ORIGINAL), changes);
        }
    }

    @Test public void shutdownDiscardsLateResponse() throws Exception {
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch finished = new CountDownLatch(1);
        AtomicInteger updates = new AtomicInteger();
        Fake fake = new Fake() {
            @Override public ControllerResponse request(String url) throws Exception {
                started.countDown();
                try {
                    Thread.sleep(10000);
                } catch (InterruptedException ignored) {
                    // Simulate an HTTP call completing despite cancellation.
                }
                finished.countDown();
                return response(OTHER, 5000);
            }
        };
        ControllerSession session = new ControllerSession(managed(), ignored -> fake);
        try {
            session.start((peer, ep) -> updates.incrementAndGet() > 0);
            assertTrue(started.await(2, TimeUnit.SECONDS));
        } finally {
            session.close();
        }
        assertTrue(finished.await(2, TimeUnit.SECONDS));
        assertTrue(fake.closed);
        assertEquals(0, updates.get());
    }
}
