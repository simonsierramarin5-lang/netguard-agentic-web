# Devpost Submission Kit — Open Agentic Web Challenge

## Project Name
**NetGuard Agentic Web**

## Tagline (Short Description)
An open, zero-backend multi-agent IT & Network Operations Workbench for IPv4 CIDR subnetting, Red Hat Linux (RH124) playbooks, and auditable Change Tickets — running 100% in your browser.

## Live Public URL (after pushing to GitHub & enabling Pages)
`https://simonsierramarin5-lang.github.io/netguard-agentic-web/`

## GitHub Repository URL
`https://github.com/simonsierramarin5-lang/netguard-agentic-web`

---

## Full Project Description (Copy & Paste into Devpost)

### Inspiration
Junior sysadmins, IT support technicians, and networking students troubleshoot the same painful issues every day: calculating IPv4/CIDR VLAN ranges without overlapping subnets, remembering exact Red Hat Linux (`firewalld`, `systemd`) or DNS (`dig`, `resolvectl`) verification and rollback commands, and documenting changes into a clean Change Ticket. Most existing tools are either static calculators or cloud SaaS dashboards requiring accounts and servers. We wanted to build a real-world IT engineering workbench as an **Open Agentic Website**—100% static, zero backend cost, privacy-preserving (BYOK), and usable both manually and through a structured team of browser-native AI agents.

### What it does
**NetGuard Agentic Web** combines an interactive client-side network operations workbench with an embedded **4-agent multi-agent network** (`netguard_ops`) conforming to the `cognizant-ai-labs/agentic-web` MVP specification:

1. **`netguard_coordinator`** *(Front-man)*: Understands plain-language IT and network operations requests, delegates to the appropriate specialist agents, and renders structured CRUSE views when helpful.
2. **`subnet_architect`**: Validates and computes IPv4 CIDR blocks (network address, broadcast, subnet mask, wildcard mask, usable host range, host count, and RFC 1918/6598 scope) and adds planned VLANs directly to the live workspace via `website_plan_subnet`.
3. **`linux_firewall_specialist`**: Searches and adds verified Red Hat Linux (RH124), `firewalld`, `systemd`, DNS, gateway TLS, VPN/Tailscale, Windows Server 2022, and IP Camera/DVR diagnostic playbooks (complete with rollback steps) via `website_add_runbook_step`.
4. **`incident_change_manager`**: Enforces optimistic concurrency (`expectedVersion`) and triggers an **irreversible** `website_publish_change_ticket` action protected by an explicit human confirmation `<dialog>` (`AssistantMount.review`), generating a timestamped `CHG-XXXX` ticket exportable as Markdown.

### How we built it
- **Standard Open Web + Official Runtime**: Built with pure ES modules (`index.html`, `styles.css`, `script.js`, `site.js`, `site-actions.js`) and the unmodified Cognizant `runtime/` bundle.
- **Declarative Multi-Agent Graph**: Authored `netguard_ops.hocon` and `agent-manifest.json`, compiled and validated with `build_network.mjs --check`, generating `netguard_ops.network.json`, `.well-known/nsdeploy.json`, `.well-known/nsdeploy-agent.json`, `agent-mcp.json`, and `bridge/action-bridge.html`.
- **Shared Single Source of Truth**: Both the manual HTML forms and the AI site actions call the exact same `App.page` operations and validation logic, guaranteeing consistent rules and preventing hallucinated IDs or stale ticket submissions.
- **Automated Verification**: Tested CIDR math, strict action schema registration, optimistic concurrency, and confirmation dialog details with Node.js built-in test runner (`node --test`), plus full browser end-to-end verification.

### Challenges we ran into
- Designing clean boundaries between what a browser-native agentic website **can** do (deterministic CIDR math, curated diagnostic runbooks, auditable ticket export) and what it **must refuse** (direct SSH or remote command execution on live hosts), enforced through grounded agent instructions.
- Ensuring `.well-known/nsdeploy.json` and static manifest files are served reliably on GitHub Pages (adding `.nojekyll` so dot-directories are not stripped).

### Accomplishments that we're proud of
- Zero-server, zero-error Open Agentic Website passing `build_network.mjs --check` cleanly.
- Clear human-in-the-loop safety for irreversible Change Ticket publication with a custom accessible `<dialog>` showing exact engineer, risk level, subnets, and playbooks before execution.
- Reusable open-source IPv4 CIDR calculator + IT diagnostic playbook action pack under the MIT License.

### What's next
- Optional partner-site linking (`allowed_peers` / `links.json`) so external inventory or ticketing Open Agentic Websites can query NetGuard's subnet planner and runbook catalog.
- VLSM automatic subnet splitter and IPv6 prefix planner.

---

## Demo Video Script (< 2 Minutes — Record in Spanish or English, No AI Voiceover)

1. **[0:00 – 0:20] Intro & Live Site**: Show `https://simonsierramarin5-lang.github.io/netguard-agentic-web/` open in your browser. Explain who you are (Simón Sierra Marín, SENA Systems & Data Networks / Red Hat RH124) and what NetGuard solves.
2. **[0:20 – 0:45] Open Agentic Web Artifacts**: Click the top pills (`agent-manifest.json`, `netguard_ops.network.json`, `.well-known/nsdeploy.json`) and toggle **⚙ Developer** in `#agent-app` to show the **4 agents** (`netguard_coordinator`, `subnet_architect`, `linux_firewall_specialist`, `incident_change_manager`) and the **5 website actions** connected.
3. **[0:45 – 1:25] Live Workbench & Agent Demo**:
   - Plan a subnet (`192.168.20.0/26`, `CCTV VLAN`, VLAN `20`) showing instant calculation (`62` usable hosts).
   - Add the **Red Hat (RH124) firewalld** playbook to the runbook.
   - Publish a **Change Ticket (`CHG-1001`)** (if using a free Otari/OpenRouter BYOK key in Settings, ask the assistant in chat to plan a subnet and publish the ticket so judges see the live browser confirmation `<dialog>`!).
   - Click **Download `.md`** to show the exported Markdown runbook.
4. **[1:25 – 1:50] Closing**: Highlight 100% static GitHub Pages hosting, zero backend, MIT open-source license, and thank the judges.
