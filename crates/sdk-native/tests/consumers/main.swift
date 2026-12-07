import Aevotum
import Foundation

let args = CommandLine.arguments
do {
    try Verifier.checkpointCommitment(args[3]).write(to: URL(fileURLWithPath: args[5]))
    let result = try Verifier.verifyAnchoredEvidence(Data(contentsOf: URL(fileURLWithPath: args[2])),
        checkpoint: args[3], pin: Data(contentsOf: URL(fileURLWithPath: args[4])))
    FileHandle.standardOutput.write(result)
} catch let e as SDKError { print(e.code) }
