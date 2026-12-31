# License boundary

Buttersauce Vault source in this repository is licensed `MIT OR Apache-2.0`. That includes the daemon, CLI, desktop companion, packaging, and the license-check code. See `LICENSE`, `LICENSE-MIT`, `LICENSE-APACHE`, and `NOTICE`.

The paid license is a commercial entitlement for official builds. Official packages verify an offline Ed25519-signed license file (`bsv license set <path>`) against the compiled `BSV_LICENSE_ISSUER_PUBKEY`. There is no phone-home server and no SaaS custody of vault contents. Building from source remains available under the open-source license.

| Tier | What the same binary already does | What a signed key unlocks |
| --- | --- | --- |
| Core (Free) | `_bsvault` daemon, encrypted vault, GitHub App/API/SSH imports, Bubblewrap phantom-token proxy, response scrubber, tripwire kill, `bsv drill`, desktop companion, local SHA-chained SQLite audit, encrypted `bsv vault export` / `restore`, organization policy, and SIEM sinks | — |
| Pro ($99/yr) | Everything in Core | Signed compliance audit bundle export (`bsv audit export`) |
| Team ($499/yr, up to 10 devs) | Everything in Core | Signed compliance audit bundle export, plus commercial support and onboarding |

Only signed audit export is gated. Organization policy and SIEM are available in Core. Team adds support and onboarding on top of the same signed-export entitlement.

An expired, missing, or invalid license never locks or deletes a user vault, and never disables `bsv vault export` or `bsv vault restore`. Paid compliance-export features fail closed; Core keeps working.

Commercial licenses are purchased via Polar at `https://buttersauce.dev/#pricing`, signed offline with Delusion Labs' Ed25519 issuer key, and delivered via email. For custom enterprise scope, contact `enterprise@buttersauce.dev`.
