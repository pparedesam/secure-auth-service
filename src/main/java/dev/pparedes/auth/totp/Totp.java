package dev.pparedes.auth.totp;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.OptionalLong;

/**
 * Time-based one-time passwords as specified by RFC 6238 (on top of HOTP, RFC 4226).
 * Stateless and thread-safe.
 */
public final class Totp {

    public enum Algorithm {
        SHA1("HmacSHA1"), SHA256("HmacSHA256"), SHA512("HmacSHA512");

        private final String jcaName;

        Algorithm(String jcaName) {
            this.jcaName = jcaName;
        }
    }

    private static final int[] POWERS_OF_TEN = {1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000};

    private final Algorithm algorithm;
    private final int digits;
    private final long stepSeconds;
    private final int allowedDriftSteps;

    public Totp(Algorithm algorithm, int digits, long stepSeconds, int allowedDriftSteps) {
        if (digits < 6 || digits > 8) {
            throw new IllegalArgumentException("digits must be between 6 and 8");
        }
        this.algorithm = algorithm;
        this.digits = digits;
        this.stepSeconds = stepSeconds;
        this.allowedDriftSteps = allowedDriftSteps;
    }

    /** Defaults used by authenticator apps: SHA1, 6 digits, 30 second steps, +/- 1 step of clock drift. */
    public static Totp standard() {
        return new Totp(Algorithm.SHA1, 6, 30, 1);
    }

    public long timeStep(Instant instant) {
        return Math.floorDiv(instant.getEpochSecond(), stepSeconds);
    }

    public String generate(byte[] secret, Instant instant) {
        return generateForStep(secret, timeStep(instant));
    }

    public String generateForStep(byte[] secret, long step) {
        byte[] counter = new byte[8];
        long value = step;
        for (int i = 7; i >= 0; i--) {
            counter[i] = (byte) (value & 0xff);
            value >>>= 8;
        }
        byte[] hash = hmac(secret, counter);
        int offset = hash[hash.length - 1] & 0x0f;
        int binary = ((hash[offset] & 0x7f) << 24)
                | ((hash[offset + 1] & 0xff) << 16)
                | ((hash[offset + 2] & 0xff) << 8)
                | (hash[offset + 3] & 0xff);
        int otp = binary % POWERS_OF_TEN[digits];
        return String.format("%0" + digits + "d", otp);
    }

    /**
     * Verifies a code against the current step and the allowed drift window.
     *
     * @return the matching time step, or empty if the code is not valid
     */
    public OptionalLong verify(byte[] secret, String code, Instant now) {
        if (code == null || code.length() != digits || !code.chars().allMatch(Character::isDigit)) {
            return OptionalLong.empty();
        }
        long current = timeStep(now);
        byte[] candidate = code.getBytes(StandardCharsets.US_ASCII);
        for (long step = current - allowedDriftSteps; step <= current + allowedDriftSteps; step++) {
            byte[] expected = generateForStep(secret, step).getBytes(StandardCharsets.US_ASCII);
            if (MessageDigest.isEqual(expected, candidate)) {
                return OptionalLong.of(step);
            }
        }
        return OptionalLong.empty();
    }

    private byte[] hmac(byte[] key, byte[] message) {
        try {
            Mac mac = Mac.getInstance(algorithm.jcaName);
            mac.init(new SecretKeySpec(key, "RAW"));
            return mac.doFinal(message);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC algorithm not available: " + algorithm.jcaName, e);
        }
    }
}
