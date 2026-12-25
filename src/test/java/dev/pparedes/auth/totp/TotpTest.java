package dev.pparedes.auth.totp;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.charset.StandardCharsets;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

class TotpTest {

    private static final byte[] SEED_SHA1 = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SEED_SHA256 = "12345678901234567890123456789012".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SEED_SHA512 =
            "1234567890123456789012345678901234567890123456789012345678901234".getBytes(StandardCharsets.US_ASCII);

    /** Test vectors from RFC 6238, Appendix B. */
    @ParameterizedTest(name = "{1} at {0}s -> {2}")
    @CsvSource({
            "59,          SHA1,   94287082",
            "59,          SHA256, 46119246",
            "59,          SHA512, 90693936",
            "1111111109,  SHA1,   07081804",
            "1111111109,  SHA256, 68084774",
            "1111111109,  SHA512, 25091201",
            "1111111111,  SHA1,   14050471",
            "1111111111,  SHA256, 67062674",
            "1111111111,  SHA512, 99943326",
            "1234567890,  SHA1,   89005924",
            "1234567890,  SHA256, 91819424",
            "1234567890,  SHA512, 93441116",
            "2000000000,  SHA1,   69279037",
            "2000000000,  SHA256, 90698825",
            "2000000000,  SHA512, 38618901",
            "20000000000, SHA1,   65353130",
            "20000000000, SHA256, 77737706",
            "20000000000, SHA512, 47863826"
    })
    void matchesRfc6238TestVectors(long epochSeconds, Totp.Algorithm algorithm, String expected) {
        Totp totp = new Totp(algorithm, 8, 30, 0);
        byte[] seed = switch (algorithm) {
            case SHA1 -> SEED_SHA1;
            case SHA256 -> SEED_SHA256;
            case SHA512 -> SEED_SHA512;
        };

        assertThat(totp.generate(seed, Instant.ofEpochSecond(epochSeconds))).isEqualTo(expected);
    }

    @Test
    void acceptsCodesWithinDriftWindowOnly() {
        Totp totp = Totp.standard();
        Instant now = Instant.ofEpochSecond(1_700_000_000L);
        String previous = totp.generate(SEED_SHA1, now.minusSeconds(30));
        String tooOld = totp.generate(SEED_SHA1, now.minusSeconds(90));

        assertThat(totp.verify(SEED_SHA1, totp.generate(SEED_SHA1, now), now)).hasValue(totp.timeStep(now));
        assertThat(totp.verify(SEED_SHA1, previous, now)).hasValue(totp.timeStep(now) - 1);
        assertThat(totp.verify(SEED_SHA1, tooOld, now)).isEmpty();
    }

    @Test
    void rejectsMalformedCodes() {
        Totp totp = Totp.standard();
        Instant now = Instant.now();

        assertThat(totp.verify(SEED_SHA1, null, now)).isEmpty();
        assertThat(totp.verify(SEED_SHA1, "12345", now)).isEmpty();
        assertThat(totp.verify(SEED_SHA1, "12a456", now)).isEmpty();
    }

    @Test
    void base32RoundTripsAndMatchesRfc4648() {
        assertThat(Base32.encode("foobar".getBytes(StandardCharsets.US_ASCII))).isEqualTo("MZXW6YTBOI");
        assertThat(Base32.decode("MZXW6YTBOI======")).isEqualTo("foobar".getBytes(StandardCharsets.US_ASCII));
        assertThat(Base32.decode(Base32.encode(SEED_SHA512))).isEqualTo(SEED_SHA512);
    }
}
