/** @odoo-module **/
/**
 * Connections (client action `mn_mcp_connections`, plan D10 / wave L6), design "Relay Ember": headline, readings
 * rail, AI clients by name (from the audit log), keys with last seen, OAuth clients and identity providers.
 * RPC `mn.mcp.glass.get_connections` (users see their own keys; managers and auditors see everything).
 */
import { Component, onWillStart, proxy, useProps } from "@odoo/owl";
import { registry } from "@web/core/registry";
import { useService } from "@web/core/utils/hooks";
import { _t } from "@web/core/l10n/translation";
import { McpHeadline, McpLedger, McpRail } from "@mn_mcp_server/core/glass";
import { useCockpitCommands } from "@mn_mcp_server/core/registry";

export class McpConnections extends Component {
    static template = "mn_mcp_server.Connections";
    static components = { McpHeadline, McpRail, McpLedger };
    props = useProps();

    setup() {
        this.orm = useService("orm");
        this.actionService = useService("action");
        this.commands = useCockpitCommands();
        this.data = proxy({ board: null });
        onWillStart(() => this.load());
    }

    async load() {
        this.data.board = await this.orm.call("mn.mcp.glass", "get_connections", []);
        this.commands(this.data.board.roles || []);
    }

    get board() {
        return this.data.board || {};
    }

    get labels() {
        return {
            refresh: _t("Refresh"),
            connect: _t("Connect an AI client"),
            clients: _t("AI clients (30 days)"),
            keys: _t("API keys"),
            oauth: _t("OAuth clients"),
            idps: _t("Identity providers"),
            emptyClients: _t("No AI client has called in 30 days."),
            emptyKeys: _t("No active key. Create one under Keys and Access > API Keys."),
            emptyOauth: _t("No OAuth client yet: they register themselves when an AI client signs in."),
            emptyIdp: _t("No identity provider. Add one to let company sign-in (ID-JAG) mint tokens."),
            client: _t("Client"),
            calls: _t("Calls"),
            keyCount: _t("Keys"),
            last: _t("Last seen"),
            key: _t("Key"),
            user: _t("User"),
            expires: _t("Expires"),
            name: _t("Name"),
            source: _t("Registered by"),
            tokens: _t("Live tokens"),
            issuer: _t("Issuer"),
            signing: _t("Signing keys"),
            linked: _t("Linked users"),
            fetched: _t("Keys fetched"),
        };
    }

    get clientCols() {
        const l = this.labels;
        return [{ key: "name", label: l.client, bar: true }, { key: "calls", label: l.calls, num: true },
            { key: "keys", label: l.keyCount, num: true }, { key: "last", label: l.last }];
    }

    get keyCols() {
        const l = this.labels;
        return [{ key: "name", label: l.key, bar: true }, { key: "user", label: l.user },
            { key: "calls", label: l.calls, num: true }, { key: "last", label: l.last },
            { key: "expires", label: l.expires }];
    }

    get oauthCols() {
        const l = this.labels;
        return [{ key: "name", label: l.name }, { key: "source", label: l.source },
            { key: "tokens", label: l.tokens, num: true }, { key: "last", label: l.last }];
    }

    get idpCols() {
        const l = this.labels;
        return [{ key: "name", label: l.name }, { key: "issuer", label: l.issuer },
            { key: "keys", label: l.signing, num: true }, { key: "users", label: l.linked, num: true },
            { key: "fetched", label: l.fetched }];
    }

    openRecord(model, row) {
        return this.actionService.doAction({
            type: "ir.actions.act_window", res_model: model, res_id: row.id, views: [[false, "form"]],
        });
    }

    connect() {
        return this.actionService.doAction("mn_mcp_server.action_mcp_connect_wizard");
    }
}

registry.category("actions").add("mn_mcp_connections", McpConnections);
