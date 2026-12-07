package dev.aevotum;

import com.sun.jna.Library;
import com.sun.jna.Native;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/** Offline checkpoint verification for Java and Kotlin/JVM. */
public final class Verifier {
    interface Abi extends Library {
        int aevotum_checkpoint_commitment_v1(byte[] text, int length, byte[] out, int capacity);
        int aevotum_verify_anchored_v1(byte[] bundle, int size, byte[] text, int length,
                                       byte[] pin, int pinSize, byte[] out, int capacity);
    }

    public static final class SdkException extends IllegalArgumentException {
        public final int code;
        SdkException(int code) { super("Aevotum SDK error " + code); this.code = code; }
    }

    private static final int MAX_BUNDLE = 67_109_107;
    private final Abi abi;

    public Verifier(String libraryPath) {
        abi = Native.load(libraryPath, Abi.class);
    }

    private static byte[] descriptor(String text) {
        if (text.length() > 305) throw new SdkException(-2);
        // The native grammar admits only ASCII. UTF-8 preserves invalid input.
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static int checked(int n) {
        if (n < 0) throw new SdkException(n);
        return n;
    }

    public byte[] checkpointCommitment(String checkpoint) {
        byte[] text = descriptor(checkpoint);
        byte[] out = new byte[48];
        checked(abi.aevotum_checkpoint_commitment_v1(text, text.length, out, out.length));
        return out;
    }

    /** Returns VerificationReport v1 JSON, including rejected histories. */
    public String verifyAnchoredEvidence(byte[] bundle, String checkpoint, byte[] pin) {
        Objects.requireNonNull(bundle);
        byte[] text = descriptor(checkpoint);
        if (pin.length != 48) throw new SdkException(-3);
        byte[] out = new byte[8192];
        int n = checked(abi.aevotum_verify_anchored_v1(bundle.length > MAX_BUNDLE ? null : bundle,
            Math.min(bundle.length, MAX_BUNDLE + 1), text, text.length, pin, pin.length, out, out.length));
        return new String(out, 0, n, StandardCharsets.UTF_8);
    }
}
