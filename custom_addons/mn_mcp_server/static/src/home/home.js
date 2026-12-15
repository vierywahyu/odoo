/** @odoo-module **/
/**
 * Home (client action `mn_mcp_home`, the app's landing page), design "Relay Ember": one headline sentence with
 * tone sigils, the readings rail, the 30-day timeline (ECharts, lazy), ledgers (tools, keys, latest calls) and the
 * cockpit tiles of the JS registry `mcp_cockpits`. One RPC: `mn.mcp.home.get_home`.
 */
import { Component, onWillStart, proxy, useProps } from "@odoo/owl";
import { registry } from "@web/core/registry";
import { useService } from "@web/core/utils/hooks";
import { _t } from "@web/core/l10n/translation";
import { McpHeadline, McpLedger, McpRail } from "@mn_mcp_server/core/glass";
import { loadECharts, timelineOption, useEChart } from "@mn_mcp_server/core/echarts";
import { useCockpitCommands, visibleCockpits } from "@mn_mcp_server/core/registry";
import { mcpIcon } from "@mn_mcp_server/core/icons";

export class McpHome extends Component {
    static template = "mn_mcp_server.Home";
    static components = { McpHeadline, McpRail, McpLedger };
    props = useProps();

    setup() {
        this.orm = useService("orm");
        this.actionService = useService("action");
        this.commands = useCockpitCommands();
        this.data = proxy({ home: null, loading: true, rev: 0 });
        this.chart = useEChart((t) => {
            const s = (this.data.home && this.data.home.series) || [];
            return timelineOption(s.map((d) => d.day.slice(5)), s.map((d) => d.calls), s.map((d) => d.errors), t,
                { calls: this.labels.calls, errors: this.labels.errors });
        }, () => [this.data.rev]);
        onWillStart(async () => {
            await Promise.all([loadECharts(), this.load()]);
        });
    }

    async load() {
        this.data.loading = true;
        this.data.home = await this.orm.call("mn.mcp.home", "get_home", []);
        this.data.loading = false;
        this.data.rev += 1;
        this.commands(this.data.home.roles || []);
    }

    get home() {
        return this.data.home || {};
    }

    get tiles() {
        return visibleCockpits(this.home.roles || []).map(([key, tile]) => ({ key, ...tile, icon: mcpIcon(tile.icon) }));
    }

    get labels() {
        return {
            refresh: _t("Refresh"),
            calls: _t("Calls"),
            errors: _t("Errors"),
            timeline: _t("Last 30 days"),
            tools: _t("Tools the AI uses (30 days)"),
            keys: _t("Keys (30 days)"),
            events: _t("Latest calls"),
            cockpits: _t("Open"),
            endpoint: _t("Endpoint"),
            empty: _t("No calls yet. Connect an AI client with an API key, then come back here."),
            tool: _t("Tool"),
            key: _t("Key"),
            user: _t("User"),
            avg: _t("Avg ms"),
            tokens: _t("Est. tokens"),
            time: _t("Time"),
            status: _t("Status"),
            ms: _t("ms"),
            waiting: _t("Waiting for approval"),
            noWaiting: _t("Nothing waits for an approver."),
            budgets: _t("Budgets this period"),
            noBudget: _t("No budget yet. Set one under Usage > Budgets."),
            ref: _t("Reference"),
            requester: _t("Requested by"),
            age: _t("Waiting"),
            model: _t("Model"),
            hint: _t("Ctrl+K opens any cockpit"),
        };
    }

    get toolCols() {
        const l = this.labels;
        return [{ key: "name", label: l.tool, bar: true }, { key: "calls", label: l.calls, num: true },
            { key: "errors", label: l.errors, num: true }, { key: "avg_ms", label: l.avg, num: true }];
    }

    get keyCols() {
        const l = this.labels;
        return [{ key: "name", label: l.key, bar: true }, { key: "user", label: l.user },
            { key: "calls", label: l.calls, num: true }, { key: "tokens", label: l.tokens, num: true }];
    }

    get eventCols() {
        const l = this.labels;
        return [{ key: "when", label: l.time }, { key: "tool", label: l.tool }, { key: "key", label: l.key },
            { key: "ms", label: l.ms, num: true }, { key: "status", label: l.status }];
    }

    get pendingCols() {
        const l = this.labels;
        return [{ key: "name", label: l.ref }, { key: "tool", label: l.tool }, { key: "model", label: l.model },
            { key: "requester", label: l.requester }, { key: "age", label: l.age }];
    }

    get lanes() {
        const tiles = Object.fromEntries(visibleCockpits(this.home.roles || []));
        return (this.home.lanes || []).filter((lane) => tiles[lane.key])
            .map((lane) => ({ ...lane, title: tiles[lane.key].title, action: tiles[lane.key].action,
                icon: mcpIcon(tiles[lane.key].icon) }));
    }

    gaugeStyle(g) {
        return `width:${Math.max(0, Math.min(100, g.pct))}%`;
    }

    openRequest(row) {
        return this.actionService.doAction({
            type: "ir.actions.act_window", res_model: "mn.mcp.approval.request", res_id: row.id,
            views: [[false, "form"]],
        });
    }

    openBudget(g) {
        return this.actionService.doAction({
            type: "ir.actions.act_window", res_model: "mn.mcp.budget", res_id: g.id, views: [[false, "form"]],
        });
    }

    openTile(tile) {
        return this.actionService.doAction(tile.action);
    }

    openEvent(row) {
        return this.actionService.doAction({
            type: "ir.actions.act_window", res_model: "mn.mcp.audit", res_id: row.id,
            views: [[false, "form"]],
        });
    }
}

registry.category("actions").add("mn_mcp_home", McpHome);
