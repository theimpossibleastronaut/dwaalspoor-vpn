# Third-party software

dwaalspoor-vpn itself has the [MIT license](LICENSE). It uses:

| Package | Used for | License |
|---|---|---|
| Go standard library | ML-KEM, ML-DSA and TLS, among others | BSD-3-Clause |
| golang.org/x/crypto, x/net, x/sys, x/term, x/time | ChaCha20, BLAKE2b, Argon2, DNS, system calls, hidden passphrase input | BSD-3-Clause |
| github.com/quic-go/quic-go | QUIC | MIT |
| gvisor.dev/gvisor | TCP/IP in user space | Apache-2.0 |
| github.com/ncruces/go-sqlite3 | SQLite without cgo, with an encrypted file | MIT |
| github.com/spf13/cobra, pflag | command line, help, autocomplete | Apache-2.0, BSD-3-Clause |
| github.com/BurntSushi/toml | configuration | MIT |
| Catppuccin, Rosé Pine, Gruvbox, Nord | colours of the GUI | MIT |
| Wintun (Windows only, separate file) | network driver | its own license for the signed DLL |
