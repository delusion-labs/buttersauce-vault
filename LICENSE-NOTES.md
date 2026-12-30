# License boundary

Buttersauce Vault source in this repository is licensed `MIT OR Apache-2.0`. See `LICENSE`, `LICENSE-MIT`, `LICENSE-APACHE`, and `NOTICE`.

Commercial Pro and Team rights are granted by an offline Ed25519-signed license file (`bsv license set <path>`). The daemon verifies that file locally against the compiled `BSV_LICENSE_ISSUER_PUBKEY`. There is no phone-home server and no SaaS custody of vault contents.

| Tier | What the same binary already does | What a signed key unlocks |
| --- | --- | --- |
| Core (Free) | `_bsvault` daemon, encrypted vault, GitHub App/API/SSH imports, Bubblewrap phantom-token proxy, response scrubber, tripwire kill, `bsv drill`, desktop companion, local SHA-chained SQLite audit, and encrypted `bsv vault export` / `restore` | — |
| Pro ($99/yr) | Everything in Core | Signed compliance audit bundle export (`bsv audit export`), direct maintainer support (`support@buttersauce.dev`) |
| Team ($499/yr, up to 10 devs) | Everything in Core | Signed compliance audit bundle export, signed `.bsvpolicy` / SIEM onboarding help, commercial seat coverage, priority support |

An expired, missing, or invalid license never locks or deletes a user vault, and never disables `bsv vault export` or `bsv vault restore`. Paid compliance-export features fail closed; Core keeps working.

Commercial licenses are purchased via Polar at `https://buttersauce.dev/#pricing`, signed offline with Delusion Labs' Ed25519 issuer key, and delivered via email.
