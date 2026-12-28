package org.amnezia.awg.controller;

import androidx.annotation.Nullable;

import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;

import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.config.ParseException;

import java.io.IOException;
import java.io.StringReader;

final class ControllerResponse {
    @Nullable final InetEndpoint endpoint;
    final long interval;

    private ControllerResponse(@Nullable final InetEndpoint endpoint, final long interval) {
        this.endpoint = endpoint;
        this.interval = Math.max(5000, interval);
    }

    static ControllerResponse parse(final String json) throws IOException, ParseException {
        boolean hasEndpoint = false;
        InetEndpoint endpoint = null;
        long interval = 0;
        try (JsonReader reader = new JsonReader(new StringReader(json))) {
            reader.setStrictness(Strictness.STRICT);
            reader.beginObject();
            while (reader.hasNext()) {
                switch (reader.nextName()) {
                    case "endpoint":
                        if (hasEndpoint)
                            throw new IOException();
                        hasEndpoint = true;
                        if (reader.peek() == JsonToken.NULL) {
                            reader.nextNull();
                        } else {
                            if (reader.peek() != JsonToken.STRING)
                                throw new IOException();
                            final String value = reader.nextString();
                            endpoint = InetEndpoint.parse(value);
                            if (endpoint.getPort() == 0 || value.contains("@") || value.contains("%"))
                                throw new IOException();
                        }
                        break;
                    case "poll_interval_millis":
                        if (interval != 0 || reader.peek() != JsonToken.NUMBER)
                            throw new IOException();
                        interval = Long.parseLong(reader.nextString());
                        if (interval <= 0)
                            throw new IOException();
                        break;
                    default:
                        reader.skipValue();
                }
            }
            reader.endObject();
            if (!hasEndpoint || interval == 0 || reader.peek() != JsonToken.END_DOCUMENT)
                throw new IOException();
        }
        return new ControllerResponse(endpoint, interval);
    }
}
