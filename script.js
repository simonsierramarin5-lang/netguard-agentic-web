// NetGuard Agentic Web — Core client-side IT & Network Operations Workbench.
// Shared single source of truth for both manual UI controls and Open Agentic Web site actions.

const STORAGE_KEY = "netguard_agentic_web_state_v1";

export const PLAYBOOK_CATALOG = [
  {
    id: "dns-resolution-audit",
    title: "DNS Resolution & Authoritative Records Audit",
    category: "Networking",
    severity: "medium",
    os: "Linux / Windows",
    summary: "Diagnose NXDOMAIN, SERVFAIL, stale resolvers, and glue/NS propagation issues.",
    commands: [
      "dig +trace example.com A",
      "dig @8.8.8.8 example.com NS +short",
      "resolvectl status || cat /etc/resolv.conf"
    ],
    rollback: "Restore /etc/resolv.conf backup or revert nameserver change in NetworkManager (nmcli)."
  },
  {
    id: "rhel-firewalld-service",
    title: "Red Hat (RH124) firewalld Zone & Port Audit",
    category: "Red Hat Linux",
    severity: "medium",
    os: "RHEL / Rocky / AlmaLinux",
    summary: "Inspect active zones, open ports, and safely expose HTTPS without disabling the firewall.",
    commands: [
      "sudo firewall-cmd --get-active-zones",
      "sudo firewall-cmd --list-all",
      "sudo firewall-cmd --permanent --add-service=https && sudo firewall-cmd --reload"
    ],
    rollback: "sudo firewall-cmd --permanent --remove-service=https && sudo firewall-cmd --reload"
  },
  {
    id: "systemd-service-recovery",
    title: "Linux systemd Service Crash & Journal Triage",
    category: "Red Hat Linux",
    severity: "high",
    os: "Linux (systemd)",
    summary: "Identify failed daemons, inspect recent journald logs, validate unit files, and restart safely.",
    commands: [
      "systemctl --failed",
      "journalctl -u <service> -n 50 --no-pager",
      "sudo systemctl daemon-reload && sudo systemctl restart <service>"
    ],
    rollback: "Revert unit override in /etc/systemd/system/<service>.service.d/ and reload daemon."
  },
  {
    id: "gateway-tls-handshake",
    title: "Router Gateway Port 80/443 & TLS Cipher Diagnostics",
    category: "Networking",
    severity: "low",
    os: "Cross-Platform",
    summary: "Verify whether a gateway blocks HTTP/80, exposes HTTPS/443, or uses legacy TLS ciphers.",
    commands: [
      "openssl s_client -connect 192.168.10.1:443 -servername 192.168.10.1 </dev/null",
      "curl -Iv --max-time 5 https://192.168.10.1/",
      "ss -tulpn | grep -E ':80|:443'"
    ],
    rollback: "Read-only diagnostic; no host configuration modified."
  },
  {
    id: "lan-arp-conflict-check",
    title: "LAN Neighbor Table & IP Conflict Audit",
    category: "Networking",
    severity: "low",
    os: "Windows / Linux",
    summary: "Detect duplicate IPv4 leases, verify gateway MAC binding, and classify randomized client MACs.",
    commands: [
      "ip neigh show",
      "arping -D -I eth0 -c 3 192.168.10.24",
      "ip route show default"
    ],
    rollback: "Read-only diagnostic; flush stale entry with `ip neigh flush dev eth0` if needed."
  },
  {
    id: "vpn-tailscale-routing",
    title: "VPN / Tailscale Split-Tunnel & Subnet Routing Check",
    category: "Security & VPN",
    severity: "medium",
    os: "Linux / Windows",
    summary: "Verify overlay interface routes, MTU, and local LAN reachability alongside Tailscale/WireGuard.",
    commands: [
      "tailscale status && tailscale netcheck",
      "ip route get 192.168.10.1",
      "ping -c 3 100.100.100.100"
    ],
    rollback: "Disable exit-node or subnet-route flag via `tailscale set --exit-node=`."
  },
  {
    id: "windows-server-backup",
    title: "Windows Server 2022 Network Services & Backup Verification",
    category: "Windows Server",
    severity: "medium",
    os: "Windows Server 2022",
    summary: "Audit DHCP/DNS service health, verify scheduled backups, and confirm clean event logs.",
    commands: [
      "Get-Service DNS,DHCPServer,W32Time | Format-Table -AutoSize",
      "Get-WBJob -Previous 3",
      "Test-NetConnection -ComputerName 192.168.10.1 -Port 443"
    ],
    rollback: "Read-only verification; use Windows Server Backup snapshot only during approved window."
  },
  {
    id: "ip-camera-dvr-vlan",
    title: "IP Camera / DVR VLAN Isolation & RTSP Port Check",
    category: "Physical & IoT Net",
    severity: "medium",
    os: "Network / NVR",
    summary: "Validate dedicated CCTV VLAN isolation, static DHCP reservations, and RTSP/554 reachability.",
    commands: [
      "nc -zv 192.168.20.10 554",
      "ip route show table main",
      "sudo firewall-cmd --zone=internal --list-rich-rules"
    ],
    rollback: "Restore switch port PVID to previous access VLAN."
  }
];

function ipv4ToInt(ip) {
  const parts = String(ip || "").trim().split(".");
  if (parts.length !== 4) return null;
  let val = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    val = (val * 256) + n;
  }
  return val >>> 0;
}

function intToIpv4(num) {
  const n = num >>> 0;
  return [
    (n >>> 24) & 255,
    (n >>> 16) & 255,
    (n >>> 8) & 255,
    n & 255
  ].join(".");
}

export function calculateIpv4Cidr(cidrInput) {
  const raw = String(cidrInput || "").trim();
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(raw);
  if (!match) {
    return { ok: false, field: "cidr", reason: "Enter a valid IPv4 CIDR block such as 192.168.10.0/24 or 10.20.0.0/26." };
  }
  const ipInt = ipv4ToInt(match[1]);
  const prefix = Number(match[2]);
  if (ipInt === null || prefix < 8 || prefix > 32) {
    return { ok: false, field: "cidr", reason: "IPv4 octets must be 0-255 and CIDR prefix must be between /8 and /32." };
  }

  const maskInt = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
  const wildcardInt = (~maskInt) >>> 0;
  const networkInt = (ipInt & maskInt) >>> 0;
  const broadcastInt = (networkInt | wildcardInt) >>> 0;
  const totalAddresses = Math.pow(2, 32 - prefix);

  let usableHosts;
  let firstHost;
  let lastHost;
  if (prefix === 32) {
    usableHosts = 1;
    firstHost = intToIpv4(networkInt);
    lastHost = intToIpv4(networkInt);
  } else if (prefix === 31) {
    usableHosts = 2;
    firstHost = intToIpv4(networkInt);
    lastHost = intToIpv4(broadcastInt);
  } else {
    usableHosts = totalAddresses - 2;
    firstHost = intToIpv4(networkInt + 1);
    lastHost = intToIpv4(broadcastInt - 1);
  }

  const firstOctet = (networkInt >>> 24) & 255;
  const secondOctet = (networkInt >>> 16) & 255;
  let scope = "Public IPv4";
  if (
    firstOctet === 10 ||
    (firstOctet === 172 && secondOctet >= 16 && secondOctet <= 31) ||
    (firstOctet === 192 && secondOctet === 168)
  ) {
    scope = "RFC 1918 Private LAN";
  } else if (firstOctet === 100 && secondOctet >= 64 && secondOctet <= 127) {
    scope = "RFC 6598 CGNAT / Tailscale";
  } else if (firstOctet === 127) {
    scope = "Loopback";
  }

  return {
    ok: true,
    cidr: `${intToIpv4(networkInt)}/${prefix}`,
    prefix,
    networkAddress: intToIpv4(networkInt),
    broadcastAddress: intToIpv4(broadcastInt),
    subnetMask: intToIpv4(maskInt),
    wildcardMask: intToIpv4(wildcardInt),
    firstUsableHost: firstHost,
    lastUsableHost: lastHost,
    totalAddresses,
    usableHosts,
    scope
  };
}

class NetGuardWorkbench {
  constructor() {
    this.state = this.loadInitialState();
    this.activeCategory = "All";
  }

  loadInitialState() {
    const fallback = {
      version: 1,
      nextSubnetSeq: 2,
      nextStepSeq: 2,
      nextTicketSeq: 1001,
      subnets: [
        {
          id: "sub-1",
          label: "Campus Wi-Fi Baseline",
          vlanId: 10,
          ...calculateIpv4Cidr("192.168.10.0/24")
        }
      ],
      runbookSteps: [
        {
          id: "step-1",
          playbookId: "lan-arp-conflict-check",
          title: PLAYBOOK_CATALOG[4].title,
          category: PLAYBOOK_CATALOG[4].category,
          severity: PLAYBOOK_CATALOG[4].severity,
          commands: [...PLAYBOOK_CATALOG[4].commands],
          rollback: PLAYBOOK_CATALOG[4].rollback,
          completed: false
        }
      ],
      tickets: []
    };
    if (typeof window === "undefined" || !window.localStorage) {
      return fallback;
    }
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (!saved) return fallback;
      const parsed = JSON.parse(saved);
      if (parsed && typeof parsed.version === "number" && Array.isArray(parsed.subnets) && Array.isArray(parsed.runbookSteps)) {
        return parsed;
      }
    } catch {
      // Ignore corrupt localStorage and start fresh.
    }
    return fallback;
  }

  saveState() {
    if (typeof window !== "undefined" && window.localStorage) {
      try {
        window.localStorage.setItem(STORAGE_KEY, JSON.stringify(this.state));
      } catch {
        // Ignore storage quota errors.
      }
    }
  }

  playbookIds() {
    return PLAYBOOK_CATALOG.map((p) => p.id);
  }

  getState() {
    return {
      ok: true,
      version: this.state.version,
      capabilities: {
        clientSideOnly: true,
        canExecuteRemoteHostCommands: false,
        note: "Runs 100% locally in the browser; produces verified CIDR plans, Red Hat/network diagnostic runbooks, and auditable Change Tickets."
      },
      playbookCatalog: PLAYBOOK_CATALOG.map((p) => ({
        id: p.id,
        title: p.title,
        category: p.category,
        severity: p.severity,
        os: p.os,
        summary: p.summary,
        commands: [...p.commands],
        rollback: p.rollback
      })),
      plannedSubnets: this.state.subnets.map((s) => ({
        id: s.id,
        label: s.label,
        vlanId: s.vlanId,
        cidr: s.cidr,
        networkAddress: s.networkAddress,
        broadcastAddress: s.broadcastAddress,
        firstUsableHost: s.firstUsableHost,
        lastUsableHost: s.lastUsableHost,
        subnetMask: s.subnetMask,
        usableHosts: s.usableHosts,
        scope: s.scope
      })),
      runbookSteps: this.state.runbookSteps.map((st) => ({
        id: st.id,
        playbookId: st.playbookId,
        title: st.title,
        category: st.category,
        severity: st.severity,
        commands: [...st.commands],
        rollback: st.rollback,
        completed: Boolean(st.completed)
      })),
      publishedTickets: this.state.tickets.slice(0, 10)
    };
  }

  planSubnet({ cidr, label, vlanId }) {
    const cleanLabel = String(label || "").trim();
    if (!cleanLabel || cleanLabel.length > 60) {
      return { ok: false, field: "label", reason: "Provide a subnet label between 1 and 60 characters." };
    }
    const calc = calculateIpv4Cidr(cidr);
    if (!calc.ok) return calc;

    let cleanVlan = null;
    if (vlanId !== undefined && vlanId !== null && vlanId !== "") {
      const v = Number(vlanId);
      if (!Number.isInteger(v) || v < 1 || v > 4094) {
        return { ok: false, field: "vlanId", reason: "VLAN ID must be an integer between 1 and 4094." };
      }
      cleanVlan = v;
    }

    const duplicate = this.state.subnets.find(
      (s) => s.cidr === calc.cidr && s.label.toLowerCase() === cleanLabel.toLowerCase()
    );
    if (duplicate) {
      return {
        ok: false,
        field: "cidr",
        reason: `Subnet ${calc.cidr} (${cleanLabel}) is already in the workspace as ${duplicate.id}.`
      };
    }

    const entry = {
      id: `sub-${this.state.nextSubnetSeq++}`,
      label: cleanLabel,
      vlanId: cleanVlan,
      ...calc
    };
    this.state.subnets.push(entry);
    this.state.version += 1;
    this.saveState();
    this.render();
    return {
      ok: true,
      version: this.state.version,
      addedSubnet: entry,
      plannedSubnetCount: this.state.subnets.length
    };
  }

  addRunbookStep({ playbookId, customNote }) {
    const pb = PLAYBOOK_CATALOG.find((p) => p.id === playbookId);
    if (!pb) {
      return {
        ok: false,
        field: "playbookId",
        reason: `Unknown playbookId "${playbookId}". Call website_get_workspace_state to read valid playbook IDs.`
      };
    }
    const existing = this.state.runbookSteps.find((s) => s.playbookId === pb.id);
    if (existing) {
      return {
        ok: false,
        field: "playbookId",
        reason: `Playbook "${pb.title}" is already in the active runbook (${existing.id}).`
      };
    }

    const note = String(customNote || "").trim();
    const step = {
      id: `step-${this.state.nextStepSeq++}`,
      playbookId: pb.id,
      title: pb.title,
      category: pb.category,
      severity: pb.severity,
      commands: [...pb.commands],
      rollback: pb.rollback,
      note: note || undefined,
      completed: false
    };
    this.state.runbookSteps.push(step);
    this.state.version += 1;
    this.saveState();
    this.render();
    return {
      ok: true,
      version: this.state.version,
      addedStep: step,
      runbookStepCount: this.state.runbookSteps.length
    };
  }

  toggleStepCompleted(stepId) {
    const step = this.state.runbookSteps.find((s) => s.id === stepId);
    if (!step) return { ok: false, reason: `Step ${stepId} not found.` };
    step.completed = !step.completed;
    this.state.version += 1;
    this.saveState();
    this.render();
    return { ok: true, version: this.state.version, step };
  }

  removeItem({ itemId }) {
    const id = String(itemId || "").trim();
    const subIdx = this.state.subnets.findIndex((s) => s.id === id);
    if (subIdx !== -1) {
      const [removed] = this.state.subnets.splice(subIdx, 1);
      this.state.version += 1;
      this.saveState();
      this.render();
      return { ok: true, version: this.state.version, removedType: "subnet", removedId: removed.id };
    }
    const stepIdx = this.state.runbookSteps.findIndex((s) => s.id === id);
    if (stepIdx !== -1) {
      const [removed] = this.state.runbookSteps.splice(stepIdx, 1);
      this.state.version += 1;
      this.saveState();
      this.render();
      return { ok: true, version: this.state.version, removedType: "runbookStep", removedId: removed.id };
    }
    return { ok: false, field: "itemId", reason: `Item "${id}" was not found in planned subnets or runbook steps.` };
  }

  checkTicket(args) {
    const engineerName = String(args?.engineerName || "").trim();
    const summary = String(args?.summary || "").trim();
    const riskLevel = String(args?.riskLevel || "").trim().toLowerCase();
    const expectedVersion = args?.expectedVersion;

    if (!engineerName || engineerName.length > 80) {
      return { ok: false, field: "engineerName", reason: "Engineer name is required (1-80 characters)." };
    }
    if (!summary || summary.length < 5 || summary.length > 200) {
      return { ok: false, field: "summary", reason: "Change ticket summary is required (5-200 characters)." };
    }
    if (!["low", "medium", "high"].includes(riskLevel)) {
      return { ok: false, field: "riskLevel", reason: "Risk level must be low, medium, or high." };
    }
    if (this.state.subnets.length === 0 && this.state.runbookSteps.length === 0) {
      return { ok: false, reason: "Add at least one planned subnet or diagnostic runbook step before publishing a Change Ticket." };
    }
    if (typeof expectedVersion !== "number" || expectedVersion !== this.state.version) {
      return {
        ok: false,
        field: "expectedVersion",
        reason: `Workspace changed (expected version ${expectedVersion}, current version ${this.state.version}). Read the latest state and try again.`
      };
    }

    return {
      ok: true,
      engineerName,
      summary,
      riskLevel,
      subnetCount: this.state.subnets.length,
      stepCount: this.state.runbookSteps.length,
      subnetList: this.state.subnets.map((s) => `${s.label} (${s.cidr})`).join(", ") || "None",
      stepList: this.state.runbookSteps.map((s) => s.title).join("; ") || "None"
    };
  }

  publishChangeTicket(args) {
    const check = this.checkTicket(args);
    if (!check.ok) return check;

    const ticket = {
      ticketId: `CHG-${this.state.nextTicketSeq++}`,
      createdAt: new Date().toISOString(),
      engineerName: check.engineerName,
      summary: check.summary,
      riskLevel: check.riskLevel,
      subnets: this.state.subnets.map((s) => ({
        label: s.label,
        vlanId: s.vlanId,
        cidr: s.cidr,
        usableHosts: s.usableHosts,
        range: `${s.firstUsableHost} - ${s.lastUsableHost}`
      })),
      steps: this.state.runbookSteps.map((st) => ({
        title: st.title,
        category: st.category,
        commands: [...st.commands],
        rollback: st.rollback
      }))
    };

    this.state.tickets.unshift(ticket);
    this.state.version += 1;
    this.saveState();
    this.render();
    return {
      ok: true,
      version: this.state.version,
      ticket
    };
  }

  exportMarkdown(ticket) {
    const lines = [
      `# ${ticket.ticketId} — ${ticket.summary}`,
      `- **Engineer:** ${ticket.engineerName}`,
      `- **Risk Level:** ${ticket.riskLevel.toUpperCase()}`,
      `- **Timestamp:** ${ticket.createdAt}`,
      "",
      "## Planned IPv4 Subnets"
    ];
    if (ticket.subnets.length === 0) {
      lines.push("- None");
    } else {
      for (const s of ticket.subnets) {
        lines.push(`- **${s.label}**${s.vlanId ? ` (VLAN ${s.vlanId})` : ""}: \`${s.cidr}\` — Usable: \`${s.range}\` (${s.usableHosts} hosts)`);
      }
    }
    lines.push("", "## Diagnostic & Remediation Runbook");
    if (ticket.steps.length === 0) {
      lines.push("- None");
    } else {
      ticket.steps.forEach((st, idx) => {
        lines.push(`### ${idx + 1}. ${st.title} (${st.category})`);
        lines.push("```bash", ...st.commands, "```");
        lines.push(`- **Rollback:** ${st.rollback}`);
      });
    }
    return lines.join("\n");
  }

  render() {
    if (typeof document === "undefined") return;

    const versionBadge = document.querySelector("#workspace-version");
    if (versionBadge) {
      versionBadge.textContent = `v${this.state.version} · ${this.state.subnets.length} subnet(s) · ${this.state.runbookSteps.length} step(s)`;
    }

    // 1. Render Planned Subnets
    const subnetList = document.querySelector("#subnet-list");
    if (subnetList) {
      if (this.state.subnets.length === 0) {
        subnetList.innerHTML = `<p class="empty-note">No subnets planned yet. Use the calculator above or ask the NetGuard Assistant to plan a VLAN.</p>`;
      } else {
        subnetList.innerHTML = this.state.subnets.map((s) => `
          <div class="subnet-card" data-id="${escapeHtml(s.id)}">
            <div class="card-top">
              <div>
                <strong>${escapeHtml(s.label)}</strong>
                ${s.vlanId ? `<span class="badge">VLAN ${s.vlanId}</span>` : ""}
                <span class="badge badge-muted">${escapeHtml(s.scope)}</span>
              </div>
              <button type="button" class="btn-ghost" data-remove="${escapeHtml(s.id)}" aria-label="Remove ${escapeHtml(s.label)}">Remove</button>
            </div>
            <div class="mono-grid">
              <div><span>CIDR</span><code>${escapeHtml(s.cidr)}</code></div>
              <div><span>Usable Range</span><code>${escapeHtml(s.firstUsableHost)} – ${escapeHtml(s.lastUsableHost)}</code></div>
              <div><span>Mask</span><code>${escapeHtml(s.subnetMask)}</code></div>
              <div><span>Broadcast</span><code>${escapeHtml(s.broadcastAddress)}</code></div>
              <div><span>Usable Hosts</span><code>${s.usableHosts.toLocaleString()}</code></div>
            </div>
          </div>
        `).join("");
      }
    }

    // 2. Render Playbook Catalog
    const catalogEl = document.querySelector("#playbook-catalog");
    if (catalogEl) {
      const addedIds = new Set(this.state.runbookSteps.map((st) => st.playbookId));
      const filtered = this.activeCategory === "All"
        ? PLAYBOOK_CATALOG
        : PLAYBOOK_CATALOG.filter((p) => p.category === this.activeCategory);

      catalogEl.innerHTML = filtered.map((p) => {
        const added = addedIds.has(p.id);
        return `
          <article class="playbook-card">
            <div class="card-top">
              <span class="badge">${escapeHtml(p.category)}</span>
              <span class="badge badge-sev-${escapeHtml(p.severity)}">${escapeHtml(p.severity)}</span>
            </div>
            <h3>${escapeHtml(p.title)}</h3>
            <p class="pb-os">${escapeHtml(p.os)}</p>
            <p class="pb-desc">${escapeHtml(p.summary)}</p>
            <pre class="cmd-preview">${escapeHtml(p.commands[0])}</pre>
            <button type="button" class="${added ? "btn-secondary" : "btn-primary"}" data-add-playbook="${escapeHtml(p.id)}" ${added ? "disabled" : ""}>
              ${added ? "Added to Runbook ✓" : "+ Add to Runbook"}
            </button>
          </article>
        `;
      }).join("");
    }

    // 3. Render Active Runbook Steps
    const runbookEl = document.querySelector("#runbook-list");
    if (runbookEl) {
      if (this.state.runbookSteps.length === 0) {
        runbookEl.innerHTML = `<p class="empty-note">Your incident runbook is empty. Add diagnostic playbooks from the catalog or ask the assistant.</p>`;
      } else {
        runbookEl.innerHTML = this.state.runbookSteps.map((st) => `
          <div class="runbook-step ${st.completed ? "is-done" : ""}">
            <div class="card-top">
              <label class="step-check">
                <input type="checkbox" data-toggle-step="${escapeHtml(st.id)}" ${st.completed ? "checked" : ""} />
                <strong>${escapeHtml(st.title)}</strong>
              </label>
              <button type="button" class="btn-ghost" data-remove="${escapeHtml(st.id)}">Remove</button>
            </div>
            ${st.note ? `<p class="step-note">Note: ${escapeHtml(st.note)}</p>` : ""}
            <pre class="cmd-block">${escapeHtml(st.commands.join("\n"))}</pre>
            <p class="rollback-line"><strong>Rollback:</strong> ${escapeHtml(st.rollback)}</p>
          </div>
        `).join("");
      }
    }

    // 4. Render Published Change Tickets
    const ticketsEl = document.querySelector("#ticket-list");
    if (ticketsEl) {
      if (this.state.tickets.length === 0) {
        ticketsEl.innerHTML = `<p class="empty-note">No published Change Tickets yet. Publish your workspace to create an auditable ticket & Markdown runbook.</p>`;
      } else {
        ticketsEl.innerHTML = this.state.tickets.map((t, idx) => `
          <div class="ticket-card">
            <div class="card-top">
              <div>
                <span class="ticket-id">${escapeHtml(t.ticketId)}</span>
                <span class="badge badge-sev-${escapeHtml(t.riskLevel)}">${escapeHtml(t.riskLevel.toUpperCase())} RISK</span>
              </div>
              <button type="button" class="btn-secondary" data-export-ticket="${idx}">Download .md</button>
            </div>
            <h4>${escapeHtml(t.summary)}</h4>
            <p class="ticket-meta">Engineer: <strong>${escapeHtml(t.engineerName)}</strong> · ${new Date(t.createdAt).toLocaleString()} · ${t.subnets.length} subnet(s), ${t.steps.length} playbook(s)</p>
          </div>
        `).join("");
      }
    }
  }

  bindDom() {
    if (typeof document === "undefined") return;

    const subnetForm = document.querySelector("#subnet-form");
    const subnetFeedback = document.querySelector("#subnet-feedback");
    if (subnetForm) {
      subnetForm.addEventListener("submit", (e) => {
        e.preventDefault();
        const cidr = document.querySelector("#cidr-input")?.value || "";
        const label = document.querySelector("#label-input")?.value || "";
        const vlanId = document.querySelector("#vlan-input")?.value || "";
        const res = this.planSubnet({ cidr, label, vlanId: vlanId ? Number(vlanId) : undefined });
        if (!res.ok) {
          if (subnetFeedback) {
            subnetFeedback.textContent = res.reason;
            subnetFeedback.className = "form-feedback is-error";
          }
          return;
        }
        if (subnetFeedback) {
          subnetFeedback.textContent = `Added ${res.addedSubnet.cidr} (${res.addedSubnet.usableHosts.toLocaleString()} usable hosts).`;
          subnetFeedback.className = "form-feedback is-ok";
        }
        subnetForm.reset();
      });
    }

    const filterRow = document.querySelector("#category-filters");
    if (filterRow) {
      filterRow.addEventListener("click", (e) => {
        const btn = e.target.closest("button[data-cat]");
        if (!btn) return;
        this.activeCategory = btn.getAttribute("data-cat") || "All";
        filterRow.querySelectorAll("button").forEach((b) => b.classList.toggle("active", b === btn));
        this.render();
      });
    }

    document.addEventListener("click", (e) => {
      const addBtn = e.target.closest("button[data-add-playbook]");
      if (addBtn) {
        this.addRunbookStep({ playbookId: addBtn.getAttribute("data-add-playbook") });
        return;
      }
      const remBtn = e.target.closest("button[data-remove]");
      if (remBtn) {
        this.removeItem({ itemId: remBtn.getAttribute("data-remove") });
        return;
      }
      const expBtn = e.target.closest("button[data-export-ticket]");
      if (expBtn) {
        const idx = Number(expBtn.getAttribute("data-export-ticket"));
        const ticket = this.state.tickets[idx];
        if (!ticket) return;
        const md = this.exportMarkdown(ticket);
        const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `${ticket.ticketId}_runbook.md`;
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
    });

    document.addEventListener("change", (e) => {
      const cb = e.target.closest("input[data-toggle-step]");
      if (cb) {
        this.toggleStepCompleted(cb.getAttribute("data-toggle-step"));
      }
    });

    const ticketForm = document.querySelector("#ticket-form");
    const ticketFeedback = document.querySelector("#ticket-feedback");
    if (ticketForm) {
      ticketForm.addEventListener("submit", (e) => {
        e.preventDefault();
        const engineerName = document.querySelector("#engineer-input")?.value || "";
        const summary = document.querySelector("#summary-input")?.value || "";
        const riskLevel = document.querySelector("#risk-input")?.value || "medium";
        const res = this.publishChangeTicket({
          engineerName,
          summary,
          riskLevel,
          expectedVersion: this.state.version
        });
        if (!res.ok) {
          if (ticketFeedback) {
            ticketFeedback.textContent = res.reason;
            ticketFeedback.className = "form-feedback is-error";
          }
          return;
        }
        if (ticketFeedback) {
          ticketFeedback.textContent = `Published ${res.ticket.ticketId} successfully!`;
          ticketFeedback.className = "form-feedback is-ok";
        }
        ticketForm.reset();
      });
    }
  }
}

function escapeHtml(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export class App {
  static page = new NetGuardWorkbench();
}

if (typeof window !== "undefined") {
  App.page.bindDom();
  App.page.render();
}
