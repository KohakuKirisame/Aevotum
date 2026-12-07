"""Aevotum evidence verification through the native v1 ABI."""
import ctypes as C
import json
import os

_U32 = C.c_uint32
_PAIR = [C.c_char_p, _U32]
_OUTPUT = [C.POINTER(C.c_ubyte), _U32]
_MAX_BUNDLE = 67_109_107

class SdkError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(f"Aevotum SDK error {code}")

def _descriptor(text):
    if not isinstance(text, str) or len(text) > 305 or not text.isascii():
        raise SdkError(-2)
    return text.encode("ascii")

def _checked(result):
    if result < 0:
        raise SdkError(result)
    return result

class Verifier:
    """Load a trusted native library by its path. All operations run offline."""
    def __init__(self, library):
        self._lib = C.CDLL(os.fspath(library))
        self._commit = self._lib.aevotum_checkpoint_commitment_v1
        self._commit.argtypes = _PAIR + _OUTPUT
        self._commit.restype = C.c_int32
        self._verify = self._lib.aevotum_verify_anchored_v1
        self._verify.argtypes = _PAIR * 3 + _OUTPUT
        self._verify.restype = C.c_int32

    def checkpoint_commitment(self, checkpoint: str) -> bytes:
        text = _descriptor(checkpoint)
        out = (C.c_ubyte * 48)()
        n = _checked(self._commit(text, len(text), out, len(out)))
        return bytes(out[:n])

    def verify_anchored_evidence(self, bundle: bytes, checkpoint: str, pin: bytes) -> dict:
        if not isinstance(bundle, bytes) or not isinstance(pin, bytes):
            raise TypeError("bundle and pin must be bytes")
        text = _descriptor(checkpoint)
        if len(pin) != 48:
            raise SdkError(-3)
        out = (C.c_ubyte * 8192)()
        size = min(len(bundle), _MAX_BUNDLE + 1)
        n = _checked(self._verify(bundle if size <= _MAX_BUNDLE else None, size, text,
                                  len(text), pin, len(pin), out, len(out)))
        return json.loads(bytes(out[:n]))
