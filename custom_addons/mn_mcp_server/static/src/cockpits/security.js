/** @odoo-module **/
/**
 * Security (client action `mn_mcp_security`, plan D10 / wave L6), design "Relay Ember": headline, readings rail,
 * chain status (green only when the recomputation says OK, labelled with what was checked), shield hits per day
 * (ECharts), hits by rule, the latest hits (no raw value: rule, place, action) and audit export target health.
 * RPC `mn.mcp.glass.get_security` (MCP managers and auditors).
 */
import { Component, onWillStart, proxy, useProps } from "@odoo/owl";
import { registry } from "@web/core/registry";
import { useService } from "@web/core/utils/hooks";
import { _t } from "@web/core/l10n/translation";
import { McpHeadline, McpLedger, McpRail } from "@mn_mcp_server/core/glass";
import { barOption, loadECharts, useEChart } from "@mn_mcp_server/core/echarts";
import { useCockpitCommands } from "@mn_mcp_server/core/registry";

export class McpSecurity extends Component {
    static template = "mn_mcp_server.Security";
    static components = { McpHeadline, McpRail, McpLedger };
    props = useProps();

    setup() {
        this.orm = useService("orm");
        this.actionService = useService("action");
        this.commands = useCockpitCommands();
        this.data = proxy({ board: null, rev: 0 });
        this.chart = useEChart((t) => {
            const s = (this.data.board && this.data.board.series) || [];
            return barOption(s.map((d) => d.day), s.map((d) => d.hits), t, [], this.labels.hits);
        }, () => [this.data.rev]);
        onWillStart(async () => {
            await Promise.all([loadECharts(), this.load()]);
        });
    }

    async load() {
        this.data.board = await this.orm.call("mn.mcp.glass", "get_security", []);
        this.data.rev += 1;
        this.commands(this.data.board.roles || []);
    }

    get board() {
        return this.data.board || {};
    }

    get labels() {
        return {
            refresh: _t("Refresh"),
            chains: _t("Hash chains"),
            hits: _t("Shield hits"),
            perDay: _t("Shield hits per day (30 days)"),
            byRule: _t("Hits by rule (30 days)"),
            latest: _t("Latest hits"),
            targets: _t("Audit export targets"),
            empty: _t("No shield hit in 30 days."),
            noTarget: _t("No export target yet. Add one under Security > Audit Export."),
            rule: _t("Rule"),
            kind: _t("Kind"),
            actions: _t("Actions"),
            when: _t("When"),
            action: _t("Action"),
            where: _t("Where"),
            key: _t("Key"),
            target: _t("Target"),
            status: _t("Last run"),
            lastRun: _t("At"),
            sent: _t("Rows sent"),
            error: _t("Error"),
            evidence: _t("Evidence packs"),
            shieldRules: _t("Shield rules"),
        };
    }

    get ruleCols() {
        const l = this.labels;
        return [{ key: "name", label: l.rule, bar: true }, { key: "kind", label: l.kind },
            { key: "hits", label: l.hits, num: true }, { key: "action", label: l.actions }];
    }

    get latestCols() {
        const l = this.labels;
        return [{ key: "when", label: l.when }, { key: "rule", label: l.rule }, { key: "action", label: l.action },
            { key: "where", label: l.where }, { key: "key", label: l.key }];
    }

    get targetCols() {
        const l = this.labels;
        return [{ key: "name", label: l.target }, { key: "kind", label: l.kind }, { key: "status", label: l.status },
            { key: "last_run", label: l.lastRun }, { key: "rows", label: l.sent, num: true },
            { key: "error", label: l.error }];
    }

    chainNote(c) {
        return c.ok ? _t("%s rows recomputed", c.checked.toLocaleString()) : _t("Broken at row %s", c.broken);
    }

    openHit(row) {
        return this.actionService.doAction({
            type: "ir.actions.act_window", res_model: "mn.mcp.shield.hit", res_id: row.id, views: [[false, "form"]],
        });
    }

    openTarget(row) {
        return this.actionService.doAction({
            type: "ir.actions.act_window", res_model: "mn.mcp.export.target", res_id: row.id,
            views: [[false, "form"]],
        });
    }

    open(xmlid) {
        return this.actionService.doAction(xmlid);
    }
}

registry.category("actions").add("mn_mcp_security", McpSecurity);
