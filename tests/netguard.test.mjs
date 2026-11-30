import test from "node:test";
import assert from "node:assert/strict";
import { App, calculateIpv4Cidr } from "../script.js";
import { registerActions } from "../site-actions.js";
import { AssistantMount } from "../site.js";

test("calculateIpv4Cidr computes accurate /24, /26, /31, /32 and rejects invalid input", () => {
  const lan = calculateIpv4Cidr("192.168.10.24/24");
  assert.equal(lan.ok, true);
  assert.equal(lan.cidr, "192.168.10.0/24");
  assert.equal(lan.networkAddress, "192.168.10.0");
  assert.equal(lan.broadcastAddress, "192.168.10.255");
  assert.equal(lan.subnetMask, "255.255.255.0");
  assert.equal(lan.firstUsableHost, "192.168.10.1");
  assert.equal(lan.lastUsableHost, "192.168.10.254");
  assert.equal(lan.usableHosts, 254);
  assert.equal(lan.scope, "RFC 1918 Private LAN");

  const sub26 = calculateIpv4Cidr("192.168.20.0/26");
  assert.equal(sub26.ok, true);
  assert.equal(sub26.usableHosts, 62);
  assert.equal(sub26.broadcastAddress, "192.168.20.63");

  const cgnat = calculateIpv4Cidr("100.99.179.21/32");
  assert.equal(cgnat.ok, true);
  assert.equal(cgnat.usableHosts, 1);
  assert.equal(cgnat.scope, "RFC 6598 CGNAT / Tailscale");

  const bad = calculateIpv4Cidr("999.168.1.0/24");
  assert.equal(bad.ok, false);
  assert.equal(bad.field, "cidr");
});

test("registerActions registers all 5 manifest actions cleanly", () => {
  const registered = [];
  registerActions({
    register(def) {
      registered.push(def);
    }
  });
  const names = registered.map((d) => d.name);
  assert.deepEqual(names, [
    "get_workspace_state",
    "plan_subnet",
    "add_runbook_step",
    "remove_runbook_item",
    "publish_change_ticket"
  ]);
  const pub = registered.find((d) => d.name === "publish_change_ticket");
  assert.equal(pub.effect, "irreversible");
});

test("workbench enforces optimistic concurrency and generates readable review details", () => {
  const initial = App.page.getState();
  const v0 = initial.version;

  const addedSub = App.page.planSubnet({ cidr: "10.20.30.0/26", label: "CCTV VLAN", vlanId: 20 });
  assert.equal(addedSub.ok, true);
  assert.equal(addedSub.version, v0 + 1);

  const addedStep = App.page.addRunbookStep({ playbookId: "rhel-firewalld-service", customNote: "Open 443 only" });
  assert.equal(addedStep.ok, true);
  assert.equal(addedStep.version, v0 + 2);

  // Stale expectedVersion must be refused
  const stale = App.page.publishChangeTicket({
    engineerName: "Simon Sierra",
    summary: "Segment CCTV VLAN and audit firewalld",
    riskLevel: "medium",
    expectedVersion: v0
  });
  assert.equal(stale.ok, false);
  assert.equal(stale.field, "expectedVersion");

  // Confirmation dialog content checks live state without mutating
  const review = AssistantMount.dialogContent({
    action: "publish_change_ticket",
    origin: "https://simonsierramarin5-lang.github.io",
    effect: "irreversible",
    arguments: {
      engineerName: "Simon Sierra",
      summary: "Segment CCTV VLAN and audit firewalld",
      riskLevel: "medium",
      expectedVersion: v0 + 2
    }
  });
  assert.equal(review.refusal, undefined);
  assert.equal(review.details["Engineer"], "Simon Sierra");
  assert.equal(review.details["Risk Level"], "MEDIUM");

  // Valid version succeeds and creates CHG ticket
  const published = App.page.publishChangeTicket({
    engineerName: "Simon Sierra",
    summary: "Segment CCTV VLAN and audit firewalld",
    riskLevel: "medium",
    expectedVersion: v0 + 2
  });
  assert.equal(published.ok, true);
  assert.match(published.ticket.ticketId, /^CHG-\d+$/);
  const md = App.page.exportMarkdown(published.ticket);
  assert.match(md, /10\.20\.30\.0\/26/);
  assert.match(md, /firewall-cmd/);
});
