// Registers NetGuard Agentic Web operations with the Open Agentic Web browser runtime.
import { App } from "./script.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.readWorkspaceAction());
    actions.register(SiteActions.planSubnetAction());
    actions.register(SiteActions.addRunbookStepAction());
    actions.register(SiteActions.removeRunbookItemAction());
    actions.register(SiteActions.publishChangeTicketAction());
  }

  static readWorkspaceAction() {
    return {
      name: "get_workspace_state",
      description: "Read the current NetGuard workbench state: available Linux/network diagnostic playbooks, planned IPv4 subnets, active incident runbook steps, current version number, and published Change Tickets. Call this before answering about playbooks or workspace items, and in the same turn before publishing a Change Ticket.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false
      },
      execute: SiteActions.readWorkspace
    };
  }

  static readWorkspace() {
    return App.page.getState();
  }

  static planSubnetAction() {
    return {
      name: "plan_subnet",
      description: "Validate, calculate, and add an IPv4 CIDR subnet (such as 192.168.10.0/26) with a descriptive label and optional VLAN ID to the visible NetGuard workbench. Returns exact network address, broadcast, usable host range, mask, host count, and updated version.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["cidr", "label"],
        properties: {
          cidr: {
            type: "string",
            minLength: 9,
            maxLength: 18,
            description: "IPv4 CIDR block such as 192.168.10.0/26 or 10.20.0.0/24."
          },
          label: {
            type: "string",
            minLength: 1,
            maxLength: 60,
            description: "Human-readable name for the subnet or VLAN."
          },
          vlanId: {
            type: "integer",
            minimum: 1,
            maximum: 4094,
            description: "Optional IEEE 802.1Q VLAN ID (1-4094)."
          }
        }
      },
      execute: SiteActions.planSubnet
    };
  }

  static planSubnet(args) {
    return App.page.planSubnet(args);
  }

  static addRunbookStepAction() {
    return {
      name: "add_runbook_step",
      description: "Add a verified Linux (Red Hat RH124), DNS, TLS, VPN, Windows Server, or LAN diagnostic playbook from the catalog to the active Incident Runbook on the page. Pass a valid playbookId from website_get_workspace_state.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["playbookId"],
        properties: {
          playbookId: {
            type: "string",
            enum: App.page.playbookIds(),
            description: "Playbook ID from website_get_workspace_state."
          },
          customNote: {
            type: "string",
            maxLength: 160,
            description: "Optional short note tailored to the visitor's incident."
          }
        }
      },
      execute: SiteActions.addRunbookStep
    };
  }

  static addRunbookStep(args) {
    return App.page.addRunbookStep(args);
  }

  static removeRunbookItemAction() {
    return {
      name: "remove_runbook_item",
      description: "Remove a planned subnet (sub-N) or runbook step (step-N) from the visible workspace by its itemId from website_get_workspace_state.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["itemId"],
        properties: {
          itemId: {
            type: "string",
            minLength: 3,
            maxLength: 32,
            description: "Exact subnet id (e.g. sub-1) or runbook step id (e.g. step-1)."
          }
        }
      },
      execute: SiteActions.removeRunbookItem
    };
  }

  static removeRunbookItem(args) {
    return App.page.removeItem(args);
  }

  static publishChangeTicketAction() {
    return {
      name: "publish_change_ticket",
      description: "Publish an auditable, timestamped Change Ticket (CHG-XXXX) locking in all currently planned subnets and diagnostic runbook steps. First call website_get_workspace_state in this same turn to read the exact current version, and ask for engineerName, summary, and riskLevel if not already provided. The browser confirmation dialog asks the visitor to confirm before execution.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["engineerName", "summary", "riskLevel", "expectedVersion"],
        properties: {
          engineerName: {
            type: "string",
            minLength: 1,
            maxLength: 80,
            description: "Name of the engineer owning the change ticket."
          },
          summary: {
            type: "string",
            minLength: 5,
            maxLength: 200,
            description: "Concise summary of the network or Linux change."
          },
          riskLevel: {
            type: "string",
            enum: ["low", "medium", "high"],
            description: "Change risk classification."
          },
          expectedVersion: {
            type: "integer",
            minimum: 1,
            description: "Latest workspace version from website_get_workspace_state or from the last write in this turn."
          }
        }
      },
      execute: SiteActions.publishChangeTicket
    };
  }

  static publishChangeTicket(args) {
    return App.page.publishChangeTicket(args);
  }
}

export const registerActions = SiteActions.registerActions;
