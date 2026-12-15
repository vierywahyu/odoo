/** @odoo-module **/
/**
 * The cockpit registry the Home draws its tiles from (plan D10).
 *
 *   import { registry } from "@web/core/registry";
 *   registry.category("mcp_cockpits").add("monitor", {
 *       title: _t("Live Monitor"),                 // literal _t() so the string is exported
 *       description: _t("Calls, errors and the busiest tools, live"),
 *       icon: "speed",                             // a name of core/icons.js
 *       action: "mn_mcp_server.action_dashboard",  // xmlid, client-action dict, or window-action dict
 *       roles: [],                                 // user approver auditor manager; [] = every MCP role
 *       sequence: 5,
 *   });
 *
 * Lanes add tiles from their own JS file (appended to web.assets_backend AFTER this file): Approvals (L1),
 * Security (L2), Connections (L4), Usage & Cost (L5).
 */
import { onWillUnmount } from "@odoo/owl";
import { _t } from "@web/core/l10n/translation";
import { registry } from "@web/core/registry";
import { useService } from "@web/core/utils/hooks";

export const mcpCockpits = registry.category("mcp_cockpits");

const BASE = [
    ["approvals", { title: _t("Approvals"), description: _t("Requests waiting for a decision, decide inline"),
        icon: "gavel", action: "mn_mcp_server.action_mcp_approvals_cockpit", roles: [], sequence: 6 }],
    ["security", { title: _t("Security"), description: _t("Shield hits, chain status, export health"),
        icon: "security", action: "mn_mcp_server.action_mcp_security_cockpit", roles: ["manager", "auditor"],
        sequence: 7 }],
    ["connections", { title: _t("Connections"), description: _t("Keys, OAuth clients, identity providers, AI clients"),
        icon: "link", action: "mn_mcp_server.action_mcp_connections_cockpit", roles: [], sequence: 9 }],
    ["monitor", { title: _t("Live Monitor"), description: _t("Calls, errors and the busiest tools, live"),
        icon: "speed", action: "mn_mcp_server.action_dashboard", roles: [], sequence: 5 }],
    ["keys", { title: _t("API keys"), description: _t("Scoped keys: models, permissions, quota"),
        icon: "key", action: "mn_mcp_server.action_api_key", roles: ["user", "auditor"], sequence: 10 }],
    ["audit", { title: _t("Audit log"), description: _t("Every call, hash-chained and append-only"),
        icon: "receipt_long", action: "mn_mcp_server.action_audit", roles: ["user", "auditor"], sequence: 20 }],
    ["oauth", { title: _t("OAuth clients"), description: _t("AI clients connected with a sign-in"),
        icon: "lock", action: "mn_mcp_server.action_mcp_oauth_client", roles: ["manager", "auditor"],
        sequence: 30 }],
    ["tools", { title: _t("Custom tools"), description: _t("Business questions as one tool each"),
        icon: "extension", action: "mn_mcp_server.action_mcp_tool", roles: ["manager", "auditor"], sequence: 40 }],
    ["metrics", { title: _t("Business metrics"), description: _t("Named, pre-approved numbers"),
        icon: "bar_chart", action: "mn_mcp_server.action_mcp_metric", roles: [], sequence: 50 }],
    ["playground", { title: _t("Playground"), description: _t("Call a tool exactly as the AI would"),
        icon: "terminal", action: "mn_mcp_server.action_mcp_playground", roles: ["manager"], sequence: 60 }],
];
for (const [key, tile] of BASE) {
    if (!mcpCockpits.contains(key)) {
        mcpCockpits.add(key, tile);
    }
}

/** Tiles a user with `roles` may open, by sequence. */
export function visibleCockpits(roles) {
    const mine = new Set(roles || []);
    return mcpCockpits
        .getEntries()
        .filter(([, tile]) => !(tile.roles || []).length || tile.roles.some((r) => mine.has(r)))
        .sort((a, b) => (a[1].sequence || 0) - (b[1].sequence || 0));
}

/**
 * Ctrl+K over the cockpits: while a board is open, every cockpit the user may open is a command of the palette
 * ("MCP: Approvals", ...). Call `refresh()` once the board knows the user's roles.
 */
export function useCockpitCommands() {
    const command = useService("command");
    const action = useService("action");
    let removers = [];
    const clear = () => {
        for (const remove of removers) {
            remove();
        }
        removers = [];
    };
    onWillUnmount(clear);
    return function refresh(roles) {
        clear();
        for (const [key, tile] of visibleCockpits(roles)) {
            removers.push(command.add(_t("MCP: %s", tile.title), () => action.doAction(tile.action),
                { category: "default", identifier: "mcp_cockpit_" + key }));
        }
    };
}
