package org.amnezia.awg.controller;

import org.amnezia.awg.crypto.Key;
import org.junit.Test;

import java.net.URL;
import java.net.URLConnection;
import java.util.Optional;

import static org.junit.Assert.*;

public class ControllerAuthTest {
    private static final String CLIENT = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    private static final String PSK = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";
    private static final String URL_BASE = "https://controller.example/v1/config";
    private static final long NOW = 1798466400L;

    private URLConnection signed(String url, String client, String psk, long time) throws Exception {
        URLConnection connection = new URL(url).openConnection();
        ControllerAuth.sign(connection, Key.fromBase64(client),
                psk == null ? Optional.empty() : Optional.of(Key.fromBase64(psk)), time);
        return connection;
    }

    @Test public void matchesIndependentVector() throws Exception {
        URLConnection request = signed(URL_BASE, CLIENT, PSK, NOW);
        assertEquals(CLIENT, request.getRequestProperty("X-AWG-Public-Key"));
        assertEquals("1798466400", request.getRequestProperty("X-AWG-Timestamp"));
        assertEquals("VOfSxGFQ+h71pJqO9GPzBfAyc0pQcjfmx/TdQKa1o0U=",
                request.getRequestProperty("X-AWG-Signature"));
    }

    @Test public void preservesRawQueryAndNormalizesAuthority() throws Exception {
        String url = "https://CONTROLLER.example:443/v1/config?q=a%2Fb&b=2";
        assertEquals("GqRVi4kjbEJsuYcedFA0eNybpcfJCmnJgFNeMjD3Gmw=",
                signed(url, CLIENT, PSK, NOW).getRequestProperty("X-AWG-Signature"));
    }

    @Test public void bindsRequestToPeerControllerAndTime() throws Exception {
        String header = "X-AWG-Signature";
        String sig = signed(URL_BASE, CLIENT, PSK, NOW).getRequestProperty(header);
        assertNotEquals(sig, signed(URL_BASE, CLIENT, PSK, NOW + 1).getRequestProperty(header));
        assertNotEquals(sig, signed(URL_BASE, PSK, PSK, NOW).getRequestProperty(header));
        assertNotEquals(sig, signed(URL_BASE, CLIENT, CLIENT, NOW).getRequestProperty(header));
        assertNotEquals(sig, signed(URL_BASE + "/x", CLIENT, PSK, NOW).getRequestProperty(header));
        assertNotEquals(sig, signed("https://other.example/v1/config", CLIENT, PSK, NOW).getRequestProperty(header));
        assertNotEquals(sig, signed("https://controller.example:8443/v1/config", CLIENT, PSK, NOW).getRequestProperty(header));
    }

    @Test public void zeroPskIsNotACredential() throws Exception {
        String zero = Key.fromBytes(new byte[32]).toBase64();
        assertNull(signed(URL_BASE, CLIENT, zero, NOW).getRequestProperty("X-AWG-Signature"));
    }

    @Test public void noIdentityWithoutPsk() throws Exception {
        URLConnection request = signed(URL_BASE, CLIENT, null, NOW);
        assertNull(request.getRequestProperty("X-AWG-Public-Key"));
        assertNull(request.getRequestProperty("X-AWG-Timestamp"));
        assertNull(request.getRequestProperty("X-AWG-Signature"));
    }
}
