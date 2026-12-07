import CAevotum
import Foundation

public struct SDKError: Error {
    public let code: Int32
}

public enum Verifier {
    private static func descriptor(_ checkpoint: String) throws -> [UInt8] {
        let bytes = Array(checkpoint.utf8.prefix(Int(AEVOTUM_DESCRIPTOR_MAX) + 1))
        guard bytes.count <= Int(AEVOTUM_DESCRIPTOR_MAX) else { throw SDKError(code: -2) }
        return bytes
    }

    public static func checkpointCommitment(_ checkpoint: String) throws -> Data {
        let text = try descriptor(checkpoint)
        var out = [UInt8](repeating: 0, count: Int(AEVOTUM_DIGEST_BYTES))
        let n = aevotum_checkpoint_commitment_v1(text, UInt32(text.count), &out, AEVOTUM_DIGEST_BYTES)
        guard n >= 0 else { throw SDKError(code: n) }
        return Data(out.prefix(Int(n)))
    }

    /// Returns UTF-8 VerificationReport v1 JSON, including rejected histories.
    public static func verifyAnchoredEvidence(_ bundle: Data, checkpoint: String, pin: Data) throws -> Data {
        let text = try descriptor(checkpoint)
        guard pin.count == Int(AEVOTUM_DIGEST_BYTES) else { throw SDKError(code: -3) }
        let length = UInt32(min(bundle.count, Int(AEVOTUM_EVIDENCE_MAX) + 1))
        var out = [UInt8](repeating: 0, count: Int(AEVOTUM_REPORT_CAPACITY))
        let n = bundle.withUnsafeBytes { bytes in
            pin.withUnsafeBytes { digest in
                aevotum_verify_anchored_v1(bytes.bindMemory(to: UInt8.self).baseAddress, length,
                    text, UInt32(text.count), digest.bindMemory(to: UInt8.self).baseAddress,
                    AEVOTUM_DIGEST_BYTES, &out, AEVOTUM_REPORT_CAPACITY)
            }
        }
        guard n >= 0 else { throw SDKError(code: n) }
        return Data(out.prefix(Int(n)))
    }
}
