//! Application parameter selection, post-quantum signatures and key establishment.
use aevotum_sdk::cnsa2::{self, DecapsulationKey, SigningKey};
fn main() -> Result<(), cnsa2::CryptoError> {
    let mut rng = getrandom::SysRng;
    let message = b"Example release manifest v1";
    let context = b"Example/Release/v1";
    let signing_key = SigningKey::generate(&mut rng)?;
    let signature = signing_key.sign_with_rng(message, context, &mut rng)?;
    cnsa2::verify_signature(&signing_key.public_key(), message, context, &signature)?;
    let receiver = DecapsulationKey::generate(&mut rng)?;
    let (ciphertext, sender_secret) = cnsa2::encapsulate(&receiver.encapsulation_key(), &mut rng)?;
    let receiver_secret = receiver.decapsulate(&ciphertext)?;
    assert_eq!(sender_secret.as_bytes(), receiver_secret.as_bytes());
    println!(
        "{}: signature verified and KEM round trip passed",
        cnsa2::PARAMETERS.id
    );
    Ok(())
}
