import dev.aevotum.Verifier;
import java.nio.file.*;
public class Probe {
    public static void main(String[] args) throws Exception {
        Verifier sdk = new Verifier(args[0]);
        try {
            Files.write(Paths.get(args[4]), sdk.checkpointCommitment(args[2]));
            System.out.println(sdk.verifyAnchoredEvidence(Files.readAllBytes(Paths.get(args[1])),
                args[2], Files.readAllBytes(Paths.get(args[3]))));
        } catch (Verifier.SdkException error) { System.out.println(error.code); }
    }
}
