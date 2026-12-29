package com.example.demo.service;

import org.springframework.stereotype.Service;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Locale;

@Service
public class TotpService {
    private static final String BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final long STEP_SECONDS = 30;

    public String newSecret() {
        byte[] bytes = new byte[20]; RANDOM.nextBytes(bytes); return encodeBase32(bytes);
    }
    public String provisioningUri(String issuer, String username, String secret) {
        String label = enc(issuer + ":" + username);
        return "otpauth://totp/" + label + "?secret=" + secret + "&issuer=" + enc(issuer) + "&algorithm=SHA1&digits=6&period=30";
    }
    public boolean verify(String secret, String code) {
        if (code == null || !code.matches("\\d{6}")) return false;
        long current = Instant.now().getEpochSecond() / STEP_SECONDS;
        for (long step = current - 1; step <= current + 1; step++) {
            if (constantTimeEquals(generate(secret, step), code)) return true;
        }
        return false;
    }
    public long matchingStep(String secret, String code) {
        if (code == null || !code.matches("\\d{6}")) return -1;
        long current = Instant.now().getEpochSecond() / STEP_SECONDS;
        for (long step = current - 1; step <= current + 1; step++)
            if (constantTimeEquals(generate(secret, step), code)) return step;
        return -1;
    }
    private String generate(String secret, long step) {
        try {
            byte[] key = decodeBase32(secret);
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            byte[] hash = mac.doFinal(new byte[] {(byte)(step >>> 56),(byte)(step >>> 48),(byte)(step >>> 40),(byte)(step >>> 32),(byte)(step >>> 24),(byte)(step >>> 16),(byte)(step >>> 8),(byte)step});
            int offset = hash[hash.length - 1] & 0x0f;
            int binary = ((hash[offset] & 0x7f) << 24) | ((hash[offset + 1] & 0xff) << 16) | ((hash[offset + 2] & 0xff) << 8) | (hash[offset + 3] & 0xff);
            return String.format(Locale.ROOT, "%06d", binary % 1_000_000);
        } catch (Exception e) { throw new IllegalArgumentException("Invalid TOTP secret", e); }
    }
    private static boolean constantTimeEquals(String a, String b) {
        return java.security.MessageDigest.isEqual(a.getBytes(StandardCharsets.US_ASCII), b.getBytes(StandardCharsets.US_ASCII));
    }
    private static String enc(String value) { return URLEncoder.encode(value, StandardCharsets.UTF_8); }
    private static String encodeBase32(byte[] data) {
        StringBuilder out = new StringBuilder(); int buffer = 0, bits = 0;
        for (byte b : data) { buffer = (buffer << 8) | (b & 255); bits += 8; while (bits >= 5) { out.append(BASE32.charAt((buffer >>> (bits -= 5)) & 31)); } }
        if (bits > 0) out.append(BASE32.charAt((buffer << (5 - bits)) & 31));
        return out.toString();
    }
    private static byte[] decodeBase32(String input) {
        String value = input.replace("=", "").toUpperCase(Locale.ROOT); java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream(); int buffer = 0, bits = 0;
        for (char c : value.toCharArray()) { int n = BASE32.indexOf(c); if (n < 0) throw new IllegalArgumentException("Bad base32"); buffer = (buffer << 5) | n; bits += 5; if (bits >= 8) out.write((buffer >>> (bits -= 8)) & 255); }
        return out.toByteArray();
    }
}
