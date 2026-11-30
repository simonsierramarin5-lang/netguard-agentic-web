# NetGuard Agentic Web

An open, 100% static **Open Agentic Web** IT & Network Operations Workbench built for the **Open Agentic Web Challenge** (Cognizant AI Labs).

## What It Does
NetGuard combines a standalone client-side network engineering workbench with an embedded **4-agent multi-agent network** conforming to `cognizant-ai-labs/agentic-web` (MVP Profile):

1. **`netguard_coordinator`** (Front-man): Triages visitor questions, routes subnetting/Linux/ticket tasks to the right specialists, and uses CRUSE components when structured views help.
2. **`subnet_architect`**: Validates and computes IPv4 CIDR blocks (`network`, `broadcast`, `subnetMask`, `usableHosts`, `firstUsableHost–lastUsableHost`, RFC 1918/6598 scope) and updates the live workspace.
3. **`linux_firewall_specialist`**: Recommends and adds verified Red Hat Linux (RH124), `firewalld`, `systemd`, DNS, gateway TLS, VPN/Tailscale, Windows Server 2022, and IP Camera/DVR VLAN diagnostic playbooks with rollback steps.
4. **`incident_change_manager`**: Validates optimistic concurrency (`expectedVersion`) and triggers an **irreversible** `publish_change_ticket` action guarded by an explicit browser confirmation dialog (`AssistantMount.review`), producing a timestamped `CHG-XXXX` ticket exportable as Markdown.

## Open Agentic Web Artifacts
- `agent-manifest.json` — Public manifest declaring `netguard_ops`, BYOK router, static deployment mode, and site actions.
- `netguard_ops.hocon` → `netguard_ops.network.json` — Compiled 4-agent network definition.
- `site-actions.js` & `site.js` — Strict schema-validated site actions (`read`, `write`, `irreversible`) and confirmation dialog wiring.
- `runtime/` — Unmodified Cognizant Open Agentic Web browser runtime.
- `.well-known/nsdeploy.json`, `agent-mcp.json`, `links.json`, `bridge/` — Auto-generated discovery and action-bridge files.

## Run Locally & Validate
Requires Node.js 22+:
```bash
node ../agentic-web-kit/agentic-web-main/skills/agentify-website/scripts/build_network.mjs netguard_ops.hocon --manifest agent-manifest.json --check
node --test tests/*.test.mjs
```

Built by **Simón Sierra Marín** (Systems Engineering Technician & Data Networks Management Technologist, SENA · Red Hat RH124).
