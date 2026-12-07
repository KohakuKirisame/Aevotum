from pathlib import Path
import json
import sys
from aevotum_sdk import Verifier, SdkError

lib, bundle, checkpoint, pin, commitment = sys.argv[1:]
sdk = Verifier(lib)
try:
    Path(commitment).write_bytes(sdk.checkpoint_commitment(checkpoint))
    print(json.dumps(sdk.verify_anchored_evidence(Path(bundle).read_bytes(), checkpoint, Path(pin).read_bytes())))
except SdkError as error:
    print(error.code)
