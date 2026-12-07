# Public synthetic regression inputs

NIST ACVP-Server, revision `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, provides the public inputs and expected results. ML-DSA-sigVer-FIPS204 group 5 case 63 uses the external pure-message interface. ML-KEM-keyGen-FIPS203 group 3 case 51 supplies `d || z` and the public key. ML-KEM-encapDecap-FIPS203 group 3 case 51 supplies the encapsulation key, input randomness, ciphertext and shared key. Large expected byte strings are recorded by SHA-384. The zero-ciphertext rejection answer is SHAKE256(z || ciphertext, 32) as specified by FIPS 203. These are public test values.

[Upstream test groups](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files)
