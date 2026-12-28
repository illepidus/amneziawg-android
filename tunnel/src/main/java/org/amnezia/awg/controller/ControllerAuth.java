package org.amnezia.awg.controller;

import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.crypto.KeyFormatException;

import java.net.URL;
import java.net.URLConnection;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Locale;
import java.util.Optional;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import static java.nio.charset.StandardCharsets.UTF_8;

final class ControllerAuth {
    private ControllerAuth() { }

    static void sign(final URLConnection connection, final Key publicKey, final Optional<Key> psk,
                     final long unixSeconds) throws GeneralSecurityException, KeyFormatException {
        if (!psk.isPresent())
            return;

        final byte[] secret = psk.get().getBytes();
        if (Arrays.equals(secret, new byte[32]))
            return;

        final URL url = connection.getURL();
        final String authority = url.getHost().toLowerCase(Locale.ROOT) + ":" +
                (url.getPort() == -1 ? 443 : url.getPort());
        final String path = url.getPath().isEmpty() ? "/" : url.getPath();
        final String target = url.getQuery() == null ? path : path + "?" + url.getQuery();
        final String client = publicKey.toBase64();
        final String message = "GET\n" + target + "\n" + unixSeconds + "\n" + client;

        // RFC 5869: no salt, one SHA-256 output block (counter 0x01).
        final Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(new byte[32], "HmacSHA256"));
        final byte[] prk = mac.doFinal(secret);
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        mac.update(("awg-controller-v1|" + authority).getBytes(UTF_8));
        final byte[] signingKey = mac.doFinal(new byte[]{1});
        mac.init(new SecretKeySpec(signingKey, "HmacSHA256"));
        final String signature = Key.fromBytes(mac.doFinal(message.getBytes(UTF_8))).toBase64();

        connection.setRequestProperty("X-AWG-Public-Key", client);
        connection.setRequestProperty("X-AWG-Timestamp", Long.toString(unixSeconds));
        connection.setRequestProperty("X-AWG-Signature", signature);
    }
}
