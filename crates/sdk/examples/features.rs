fn main() {
    println!("Aevotum SDK {}", aevotum_sdk::SDK_VERSION);
    println!(
        "Implementation stage: {}",
        aevotum_sdk::IMPLEMENTATION_STAGE
    );
    println!("Compiled feature selections (not operational capabilities):");
    println!("  verify: {}", cfg!(feature = "verify"));
    println!("  signing: {}", cfg!(feature = "signing"));
    println!("  agreements: {}", cfg!(feature = "agreements"));
    println!("  client: {}", cfg!(feature = "client"));
}
