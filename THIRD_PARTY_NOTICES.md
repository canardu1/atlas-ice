# Third-party components

ATLAS//ICE's own code (the brain, the dashboard, the installer and scripts) is
MIT-licensed. It works together with these projects, which keep their own licenses.

| Component | What it does here | License | Source |
|-----------|-------------------|---------|--------|
| [endlessh-go](https://github.com/shizunge/endlessh-go) | SSH tarpit | GPL-3.0 | built unmodified from the commit pinned in `versions.env` |
| [Beelzebub](https://github.com/mariocandela/beelzebub) | LLM-driven fake SSH shell | GPL-3.0 | built unmodified from the tag pinned in `versions.env` |
| [CrowdSec](https://github.com/crowdsecurity/crowdsec) | log analysis, ban decisions, community blocklist | MIT | installed from the official CrowdSec apt repository |
| [CrowdSec firewall bouncer](https://github.com/crowdsecurity/cs-firewall-bouncer) | applies bans with iptables | MIT | installed from the official CrowdSec apt repository |
| [three.js](https://threejs.org) | 3D globe in the dashboard | MIT | loaded from cdnjs |

Release archives contain compiled binaries of endlessh-go and Beelzebub. Their
complete corresponding source code is attached to every GitHub release
(`endlessh-go-source.tar.gz`, `beelzebub-source.tar.gz`), and their license texts
are included in each archive under `licenses/`.

`config/beelzebub/` holds configuration files written for ATLAS//ICE in the format
Beelzebub expects.
