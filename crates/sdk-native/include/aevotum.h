#ifndef AEVOTUM_SDK_H
#define AEVOTUM_SDK_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define AEVOTUM_DESCRIPTOR_MAX 305u
#define AEVOTUM_DIGEST_BYTES 48u
#define AEVOTUM_REPORT_CAPACITY 8192u
#define AEVOTUM_EVIDENCE_MAX 67109107u
enum aevotum_error {
    AEVOTUM_INVALID_INPUT = -1, AEVOTUM_INVALID_CHECKPOINT = -2,
    AEVOTUM_ANCHOR_MISMATCH = -3, AEVOTUM_OUTPUT_TOO_SMALL = -4, AEVOTUM_INTERNAL = -5
};

/* Return bytes written or a negative error. Output has no terminating NUL.
 * Caller owns all buffers. Admitted inputs must stay readable and unchanged,
 * output must be writable and disjoint. Empty or oversized bundle may be NULL.
 * checkpoint is canonical ASCII. The 48-byte pin comes from the host's
 * independently authenticated log/chain receipt. A returned report can reject. */
int32_t aevotum_checkpoint_commitment_v1(const uint8_t *checkpoint, uint32_t checkpoint_len,
                                         uint8_t *out, uint32_t capacity);
int32_t aevotum_verify_anchored_v1(const uint8_t *bundle, uint32_t bundle_len,
                                   const uint8_t *checkpoint, uint32_t checkpoint_len,
                                   const uint8_t *pin, uint32_t pin_len,
                                   uint8_t *out, uint32_t capacity);

#ifdef __cplusplus
}
#endif
#endif
