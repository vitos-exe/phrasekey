# phrasekey

Deterministically derive an Ed25519 SSH key pair from a passphrase. Same phrase, same keys, every time.

```sh
phrasekey "my phrase" > id_phrase && chmod 600 id_phrase   # private key
phrasekey --pub "my phrase" > id_phrase.pub                # public key
echo "my phrase" | phrasekey                               # phrase via stdin (avoids shell history)
```

Keys come from scrypt (N=2^17, r=8, p=1, fixed salt `sshkey-from-phrase/v1`) over the phrase. These
parameters are part of the format: changing them changes every key. Security equals phrase strength —
use a long random passphrase.

Build: `cargo build --release`. Binaries for Linux, macOS and Windows are on the Releases page.
