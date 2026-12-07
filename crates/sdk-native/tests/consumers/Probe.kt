import dev.aevotum.Verifier
import java.io.File

fun main(args: Array<String>) {
    val sdk = Verifier(args[0])
    try {
        File(args[4]).writeBytes(sdk.checkpointCommitment(args[2]))
        println(sdk.verifyAnchoredEvidence(File(args[1]).readBytes(), args[2], File(args[3]).readBytes()))
    } catch (e: Verifier.SdkException) {
        println(e.code)
    }
}
