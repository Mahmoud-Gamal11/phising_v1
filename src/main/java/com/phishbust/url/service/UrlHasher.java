package com.phishbust.url.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Objects;
import org.springframework.stereotype.Component;

/**
 * Generates deterministic lowercase 64-character SHA-256 hex digests for normalized URLs.
 */
@Component
public class UrlHasher {

    private static final HexFormat HEX_FORMAT = HexFormat.of();

    /**
     * Computes the lowercase hex SHA-256 hash of the given normalized URL.
     *
     * @param normalizedUrl non-null normalized URL string
     * @return 64-character lowercase hexadecimal SHA-256 digest
     */
    public String sha256Hex(String normalizedUrl) {
        Objects.requireNonNull(normalizedUrl, "normalizedUrl must not be null");
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(normalizedUrl.getBytes(StandardCharsets.UTF_8));
            return HEX_FORMAT.formatHex(hashBytes);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm is unavailable in the JVM.", ex);
        }
    }
}
