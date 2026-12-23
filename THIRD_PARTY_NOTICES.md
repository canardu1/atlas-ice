# Third-party components

ATLAS//ICE's own code (the tarpit, the brain, the dashboard, the installer and scripts) is
MIT-licensed. It works together with these projects, which keep their own licenses.

| Component | What it does here | License | Source |
|-----------|-------------------|---------|--------|
| [Beelzebub](https://github.com/mariocandela/beelzebub) | LLM-driven fake SSH shell | GPL-3.0 | built from the tag pinned in `versions.env`, with the changes in `patches/beelzebub/` |
| [Galah](https://github.com/0x4D31/galah) | optional LLM answers for web paths no decoy knows | Apache-2.0 | built from the commit pinned in `versions.env`, with the change in `patches/galah/` |
| [go-pot](https://github.com/ryanolee/go-pot) | tarpit that streams endless fake secrets to secrets-file thieves | MIT (its bundled SchemaStore data: Apache-2.0) | built unchanged from the commit pinned in `versions.env` |
| [CrowdSec](https://github.com/crowdsecurity/crowdsec) | log analysis, ban decisions, community blocklist | MIT | installed from the official CrowdSec apt repository |
| [CrowdSec firewall bouncer](https://github.com/crowdsecurity/cs-firewall-bouncer) | applies bans with iptables | MIT | installed from the official CrowdSec apt repository |
| [Ollama](https://github.com/ollama/ollama) | optional local model for the fake shell | MIT | installed with Ollama's own script, only if you choose it |
| [three.js](https://threejs.org) | 3D globe in the dashboard | MIT | loaded from cdnjs |
| [BIP-0039 English wordlist](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt) | the 2048 words the installer draws each bait wallet's fresh seed from (`scripts/bip39-english.txt`, unchanged, SHA-256 `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`) | no license stated in BIP-0039; the same list ships under MIT in [trezor/python-mnemonic](https://github.com/trezor/python-mnemonic) | bitcoin/bips repository |
| [Natural Earth](https://www.naturalearthdata.com) | land and country outlines on the globe (110m), packed as dot lists in `brain/public/globe/` and as a bitmap in the dashboard | public domain | via the world-atlas package |

The tarpit is original code. Its idea and its log format come from
[endlessh](https://github.com/skeeto/endlessh) by Christopher Wellons (public domain),
so CrowdSec's endlessh parser reads its log unchanged.

Release archives contain compiled Beelzebub binaries, built with the ATLAS//ICE changes in
`patches/beelzebub/` (each changed file says so). Its complete corresponding source, changes
included, is attached to every GitHub release (`beelzebub-source.tar.gz`), and its license
text is included in each archive under `licenses/`.

Release archives also contain a compiled Galah binary, built with the change in
`patches/galah/`, which is marked in the changed file. Its license text is under `licenses/`,
next to go-pot's (built unchanged).

`config/beelzebub/` holds configuration files written for ATLAS//ICE in the format
Beelzebub expects.
