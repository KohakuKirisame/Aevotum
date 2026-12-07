<?php
require getenv('AEVOTUM_PHP_BINDING');
[, $lib, $bundle, $checkpoint, $pin, $commitment] = $argv;
$sdk = new Aevotum\Verifier($lib);
try {
    file_put_contents($commitment, $sdk->checkpointCommitment($checkpoint));
    echo json_encode($sdk->verifyAnchoredEvidence(file_get_contents($bundle), $checkpoint, file_get_contents($pin)), JSON_THROW_ON_ERROR);
} catch (RuntimeException $error) {
    echo $error->getCode();
}
