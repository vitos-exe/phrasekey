use clap::Parser;
use ssh_key::{private::Ed25519Keypair, LineEnding, PrivateKey};

#[derive(Debug, Parser)]
#[command(about = "Derive an Ed25519 SSH key pair from a passphrase")]
struct Args {
    /// Print the public key instead of the private key
    #[arg(long = "pub")]
    pub_key: bool,
    /// Passphrase to derive the key from (read from stdin if omitted)
    phrase: Option<String>,
}

fn main() {
    let args = Args::parse();
    let phrase = args.phrase.unwrap_or_else(|| {
        let mut s = String::new();
        std::io::stdin().read_line(&mut s).unwrap();
        s.trim_end().into()
    });

    // Fixed KDF parameters: changing them changes the keys.
    let mut seed = [0u8; 32];
    let params = scrypt::Params::new(17, 8, 1, 32).unwrap();
    scrypt::scrypt(phrase.as_bytes(), b"sshkey-from-phrase/v1", &params, &mut seed).unwrap();

    let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    if args.pub_key {
        println!("{}", key.public_key().to_openssh().unwrap());
    } else {
        print!("{}", key.to_openssh(LineEnding::LF).unwrap().as_str());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn parses_public_key_option_and_phrase() {
        let args = Args::try_parse_from(["phrasekey", "--pub", "my phrase"]).unwrap();

        assert!(args.pub_key);
        assert_eq!(args.phrase.as_deref(), Some("my phrase"));
    }

    #[test]
    fn phrase_is_optional_for_stdin_input() {
        let args = Args::try_parse_from(["phrasekey"]).unwrap();

        assert!(!args.pub_key);
        assert_eq!(args.phrase, None);
    }

    #[test]
    fn help_lists_supported_arguments() {
        let help = Args::command().render_help().to_string();

        assert!(help.contains("--pub"));
        assert!(help.contains("[PHRASE]"));
    }
}
