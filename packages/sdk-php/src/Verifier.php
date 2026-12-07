<?php
declare(strict_types=1);

namespace Aevotum;

use FFI;
use RuntimeException;

final class Verifier
{
    private FFI $abi;

    public function __construct(string $libraryPath)
    {
        $this->abi = FFI::cdef(<<<'C'
            int32_t aevotum_checkpoint_commitment_v1(const char*, uint32_t, char*, uint32_t);
            int32_t aevotum_verify_anchored_v1(const char*, uint32_t, const char*, uint32_t,
                                               const char*, uint32_t, char*, uint32_t);
            C, $libraryPath);
    }

    private function result(FFI\CData $out, int $size): string
    {
        if ($size < 0) {
            throw new RuntimeException("Aevotum SDK error " . $size, $size);
        }
        return FFI::string($out, $size);
    }

    public function checkpointCommitment(string $checkpoint): string
    {
        if (strlen($checkpoint) > 305) {
            throw new RuntimeException("Invalid checkpoint", -2);
        }
        $out = $this->abi->new("char[48]");
        $n = $this->abi->aevotum_checkpoint_commitment_v1($checkpoint, strlen($checkpoint), $out, 48);
        return $this->result($out, $n);
    }

    public function verifyAnchoredEvidence(string $bundle, string $checkpoint, string $pin): array
    {
        if (strlen($checkpoint) > 305 || strlen($pin) !== 48) {
            $code = strlen($checkpoint) > 305 ? -2 : -3;
            throw new RuntimeException("Invalid checkpoint or commitment", $code);
        }
        $out = $this->abi->new("char[8192]");
        $size = min(strlen($bundle), 67109108);
        $n = $this->abi->aevotum_verify_anchored_v1($size > 67109107 ? null : $bundle,
            $size, $checkpoint, strlen($checkpoint), $pin, strlen($pin), $out, 8192);
        return json_decode($this->result($out, $n), true, 512, JSON_THROW_ON_ERROR);
    }
}
