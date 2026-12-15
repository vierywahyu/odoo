/** @odoo-module **/
/**
 * Live Monitor (client action `mn_mcp_monitor`, the first cockpit of `mcp_cockpits`), design "Relay Ember": dark,
 * headline + readings rail + 24-hour ECharts timeline + top-tools ledger + live feed. RPC
 * `mn.mcp.home.get_monitor`, refreshed every 15 s while open.
 */
import { Component, onWillStart, onWillUnmount, proxy, useProps } from "@odoo/owl";
import { registry } from "@web/core/registry";
import { useService } from "@web/core/utils/hooks";
import { _t } from "@web/core/l10n/translation";
import { McpHeadline, McpLedger, McpRail } from "@mn_mcp_server/core/glass";
import { loadECharts, timelineOption, useEChart } from "@mn_mcp_server/core/echarts";

const REFRESH_MS = 15000;

export class McpMonitor extends Component {
    static template = "mn_mcp_server.Monitor";
    static components = { McpHeadline, McpRail, McpLedger };
    props = useProps();

    setup() {
        this.orm = useService("orm");
        this.actionService = useService("action");
        this.data = proxy({ mon: null, rev: 0 });
        this.chart = useEChart((t) => {
            const s = (this.data.mon && this.data.mon.series) || [];
            return timelineOption(s.map((d) => d.hour), s.map((d) => d.calls), s.map((d) => d.errors), t,
                { calls: this.labels.calls, errors: this.labels.errors });
        }, () => [this.data.rev]);
        onWillStart(async () => {
            await Promise.all([loadECharts(), this.load()]);
        });
        this.timer = setInterval(() => this.load(), REFRESH_MS);
        onWillUnmount(() => clearInterval(this.timer));
    }

    async load() {
        this.data.mon = await this.orm.call("mn.mcp.home", "get_monitor", []);
        this.data.rev += 1;
    }

    get mon() {
        return this.data.mon || {};
    }

    get labels() {
        return {
            refresh: _t("Refresh"),
            calls: _t("Calls"),
            errors: _t("Errors"),
            timeline: _t("Last 24 hours"),
            tools: _t("Top tools (24 hours)"),
            feed: _t("Live feed"),
            empty: _t("No calls in the last 24 hours."),
            tool: _t("Tool"),
            key: _t("Key"),
            client: _t("Client"),
            avg: _t("Avg ms"),
            tokens: _t("Est. tokens"),
            time: _t("Time"),
            status: _t("Status"),
            ms: _t("ms"),
            updated: _t("Updated"),
        };
    }

    get toolCols() {
        const l = this.labels;
        return [{ key: "name", label: l.tool, bar: true }, { key: "calls", label: l.calls, num: true },
            { key: "errors", label: l.errors, num: true }, { key: "avg_ms", label: l.avg, num: true },
            { key: "tokens", label: l.tokens, num: true }];
    }

    get feedCols() {
        const l = this.labels;
        return [{ key: "when", label: l.time }, { key: "tool", label: l.tool }, { key: "key", label: l.key },
            { key: "client", label: l.client }, { key: "ms", label: l.ms, num: true },
            { key: "status", label: l.status }];
    }

    openEvent(row) {
        return this.actionService.doAction({
            type: "ir.actions.act_window", res_model: "mn.mcp.audit", res_id: row.id,
            views: [[false, "form"]],
        });
    }
}

registry.category("actions").add("mn_mcp_monitor", McpMonitor);
