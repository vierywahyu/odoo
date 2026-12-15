/** @odoo-module **/
/**
 * The icon subset of mn_mcp_server: names of the Odoo 20 Material Symbols subset
 * (addons/web/tooling/icons/icons_wishlist.txt). No Font Awesome anywhere (test_meta checks).
 * Usage in templates: <i class="oi" t-att-data-icon="mcpIcon('key')"/>.
 */
export const MCP_ICONS = [
    "home", "speed", "key", "lock", "link", "history", "security", "gavel", "terminal", "play_arrow", "description",
    "book", "person", "group", "settings", "refresh", "warning", "check_circle", "error", "schedule", "show_chart",
    "bar_chart", "table", "database", "code", "extension", "verified", "visibility", "storage", "dns",
    "receipt_long", "public", "send", "tune", "wand_stars", "checklist",
];
const KNOWN = new Set(MCP_ICONS);

export function mcpIcon(name) {
    return KNOWN.has(name) ? name : "extension";
}
