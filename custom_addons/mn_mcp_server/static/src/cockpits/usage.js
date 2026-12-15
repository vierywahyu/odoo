/** @odoo-module **/
/**
 * Usage & Cost (client action `mn_mcp_usage`, lane L5), design "Relay Ember": headline with tone sigils, readings
 * rail, a daily timeline (calls, errors, estimated tokens), ledgers of the top keys / tools / clients with in-row
 * magnitude bars (click a row to filter the whole board), and budget gauges. RPC `mn.mcp.usage.day.get_usage`.
 * Token figures are estimates and say so.
 */
import { Component, onWillStart, proxy, useProps } from "@odoo/owl";
import { registry } from "@web/core/registry";
import { useService } from "@web/core/utils/hooks";
import { _t } from "@web/core/l10n/translation";
import { McpHeadline, McpLedger, McpRail } from "@mn_mcp_server/core/glass";
import { fade, loadECharts, useEChart } from "@mn_mcp_server/core/echarts";
import { mcpCockpits } from "@mn_mcp_server/core/registry";

const PERIODS = [7, 30, 90];

/** Calls (ember bars), errors (bad line) and estimated tokens (info line, right axis) per day. */
export function usageOption(series, t, words) {
    if (!series || !series.length) {
        return null;
    }
    return {
        backgroundColor: "transparent",
        textStyle: { fontFamily: "inherit", color: t.text },
        animationDuration: 600,
        tooltip: { trigger: "axis", backgroundColor: t.raised, borderColor: t.line, textStyle: { color: t.text } },
        legend: { data: [words.calls, words.errors, words.tokens], right: 0, top: 0, textStyle: { color: t.muted } },
        grid: { left: 6, right: 6, top: 30, bottom: 4, containLabel: true },
        xAxis: { type: "category", data: series.map((d) => d.label), axisLine: { lineStyle: { color: t.line } },
            axisLabel: { color: t.muted, fontSize: 11, hideOverlap: true }, axisTick: { show: false } },
        yAxis: [
            { type: "value", minInterval: 1, axisLabel: { color: t.muted, fontSize: 11 }, splitLine: { show: false } },
            { type: "value", axisLabel: { color: t.muted, fontSize: 11 }, splitLine: { show: false } },
        ],
        series: [
            { name: words.calls, type: "bar", data: series.map((d) => d.calls), barMaxWidth: 16,
                itemStyle: { color: t.ember, borderRadius: [3, 3, 0, 0] } },
            { name: words.errors, type: "line", data: series.map((d) => d.errors), smooth: true, symbol: "none",
                itemStyle: { color: t.bad }, lineStyle: { color: t.bad, width: 2 },
                areaStyle: { color: fade(t.bad, 0.12) || undefined } },
            { name: words.tokens, type: "line", yAxisIndex: 1, data: series.map((d) => d.tokens), smooth: true,
                symbol: "none", itemStyle: { color: t.info }, lineStyle: { color: t.info, width: 1.5, type: "dashed" } },
        ],
    };
}

export class McpUsage extends Component {
    static template = "mn_mcp_server.Usage";
    static components = { McpHeadline, McpRail, McpLedger };
    props = useProps();

    setup() {
        this.orm = useService("orm");
        this.actionService = useService("action");
        this.periods = PERIODS;
        this.data = proxy({ usage: null, rev: 0, days: 30, filters: {}, loading: false });
        this.chart = useEChart(
            (t) => usageOption((this.data.usage && this.data.usage.series) || [], t, this.labels),
            () => [this.data.rev]
        );
        onWillStart(async () => {
            await Promise.all([loadECharts(), this.load()]);
        });
    }

    async load() {
        this.data.loading = true;
        try {
            this.data.usage = await this.orm.call("mn.mcp.usage.day", "get_usage", [],
                { days: this.data.days, filters: { ...this.data.filters } });
            this.data.rev += 1;
        } finally {
            this.data.loading = false;
        }
    }

    get usage() {
        return this.data.usage || {};
    }

    get labels() {
        return {
            refresh: _t("Refresh"),
            calls: _t("Calls"),
            errors: _t("Errors"),
            tokens: _t("Est. tokens"),
            timeline: _t("Per day"),
            keys: _t("Top keys"),
            tools: _t("Top tools"),
            clients: _t("Top AI clients"),
            budgets: _t("Budgets this period"),
            empty: _t("No calls in this period."),
            noBudget: _t("No budget yet. Set one under Usage > Budgets."),
            key: _t("Key"),
            tool: _t("Tool"),
            client: _t("Client"),
            errorRate: _t("Errors %"),
            filtered: _t("Filtered by"),
            clear: _t("Clear"),
            daily: _t("Daily rows"),
        };
    }

    cols(label) {
        const l = this.labels;
        return [{ key: "name", label, bar: true }, { key: "calls", label: l.calls, num: true },
            { key: "error_pct", label: l.errorRate, num: true }, { key: "tokens", label: l.tokens, num: true }];
    }

    get filterChips() {
        const f = this.data.filters;
        const names = (this.usage.filter_labels) || {};
        const chips = [];
        if (f.api_key_id) {
            chips.push({ key: "api_key_id", label: this.labels.key, value: names.api_key_id || f.api_key_id });
        }
        if (f.tool_name) {
            chips.push({ key: "tool_name", label: this.labels.tool, value: f.tool_name });
        }
        if (f.client_name) {
            chips.push({ key: "client_name", label: this.labels.client, value: f.client_name });
        }
        return chips;
    }

    onRow(row) {
        if (!row || row.value === "" || row.value === undefined || row.value === null) {
            return;
        }
        this.data.filters = { ...this.data.filters, [row.filter]: row.value };
        return this.load();
    }

    clearFilter(key) {
        const next = { ...this.data.filters };
        delete next[key];
        this.data.filters = next;
        return this.load();
    }

    setDays(days) {
        this.data.days = days;
        return this.load();
    }

    daysLabel(p) {
        return _t("%s days", p);
    }

    chipLabel(chip) {
        return _t("%(label)s: %(value)s", { label: chip.label, value: chip.value });
    }

    gaugeMeta(g) {
        const params = { scope: g.scope, target: g.target, period: g.period, pct: `${g.warn_pct}%` };
        return g.action === "block"
            ? _t("%(scope)s %(target)s, %(period)s: warns at %(pct)s, blocks at the cap", params)
            : _t("%(scope)s %(target)s, %(period)s: warns at %(pct)s, never blocks", params);
    }

    gaugeStyle(g) {
        return `width:${Math.max(0, Math.min(100, g.pct))}%`;
    }

    warnStyle(g) {
        return `inset-inline-start:${Math.max(0, Math.min(100, g.warn_pct))}%`;
    }

    openBudget(g) {
        return this.actionService.doAction({
            type: "ir.actions.act_window", res_model: "mn.mcp.budget", res_id: g.id, views: [[false, "form"]],
        });
    }

    openDaily() {
        return this.actionService.doAction("mn_mcp_server.action_mcp_usage_day");
    }
}

registry.category("actions").add("mn_mcp_usage", McpUsage);

if (!mcpCockpits.contains("usage")) {
    mcpCockpits.add("usage", {
        title: _t("Usage & Cost"),
        description: _t("Calls, estimated tokens, error tails and budgets"),
        icon: "show_chart",
        action: "mn_mcp_server.action_mcp_usage",
        roles: [],
        sequence: 8,
    });
}
