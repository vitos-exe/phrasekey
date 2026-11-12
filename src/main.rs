use ssh_key::{private::Ed25519Keypair, LineEnding, PrivateKey};

// Usage: phrasekey [--pub] [phrase]   (phrase from stdin if omitted)
fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let public = args.first().is_some_and(|a| a == "--pub") && { args.remove(0); true };
    let phrase = args.pop().unwrap_or_else(|| {
        let mut s = String::new();
        std::io::stdin().read_line(&mut s).unwrap();
        s.trim_end().into()
    });

    // Fixed KDF parameters: changing them changes the keys.
    let mut seed = [0u8; 32];
    let params = scrypt::Params::new(17, 8, 1, 32).unwrap();
    scrypt::scrypt(phrase.as_bytes(), b"sshkey-from-phrase/v1", &params, &mut seed).unwrap();

    let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    if public {
        println!("{}", key.public_key().to_openssh().unwrap());
    } else {
        print!("{}", key.to_openssh(LineEnding::LF).unwrap().as_str());
    }
}
