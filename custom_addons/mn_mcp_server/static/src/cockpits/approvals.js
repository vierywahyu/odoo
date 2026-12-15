/** @odoo-module **/
/**
 * Approvals (client action `mn_mcp_approvals`, plan D10 / wave L6), design "Relay Ember": headline, readings rail,
 * the waiting queue as cards (decide inline: the request's own action_approve / action_deny, so the form's checks
 * apply: no self-approval, digest, expiry), aging (ECharts), requests per rule and the latest decisions.
 * RPC `mn.mcp.glass.get_approvals`.
 */
import { Component, onWillStart, proxy, useProps } from "@odoo/owl";
import { registry } from "@web/core/registry";
import { useService } from "@web/core/utils/hooks";
import { _t } from "@web/core/l10n/translation";
import { McpHeadline, McpLedger, McpRail } from "@mn_mcp_server/core/glass";
import { barOption, loadECharts, useEChart } from "@mn_mcp_server/core/echarts";
import { useCockpitCommands } from "@mn_mcp_server/core/registry";

export class McpApprovals extends Component {
    static template = "mn_mcp_server.Approvals";
    static components = { McpHeadline, McpRail, McpLedger };
    props = useProps();

    setup() {
        this.orm = useService("orm");
        this.actionService = useService("action");
        this.notification = useService("notification");
        this.commands = useCockpitCommands();
        this.data = proxy({ board: null, rev: 0, busy: 0 });
        this.chart = useEChart((t) => {
            const aging = (this.data.board && this.data.board.aging) || [];
            return barOption(aging.map((a) => a.label), aging.map((a) => a.count), t,
                ["neutral", "neutral", "warn", "bad"]);
        }, () => [this.data.rev]);
        onWillStart(async () => {
            await Promise.all([loadECharts(), this.load()]);
        });
    }

    async load() {
        this.data.board = await this.orm.call("mn.mcp.glass", "get_approvals", []);
        this.data.rev += 1;
        this.commands(this.data.board.roles || []);
    }

    get board() {
        return this.data.board || {};
    }

    get labels() {
        return {
            refresh: _t("Refresh"),
            queue: _t("Waiting for a decision"),
            emptyQueue: _t("Nothing waits for a decision. Calls that match an approver rule appear here."),
            aging: _t("How long they wait"),
            rules: _t("Requests per rule (30 days)"),
            history: _t("Latest decisions"),
            emptyHistory: _t("No decision in the last 30 days."),
            approve: _t("Approve and run"),
            deny: _t("Deny"),
            open: _t("Open"),
            by: _t("Requested by"),
            age: _t("Waiting"),
            expires: _t("Expires in"),
            notYours: _t("You cannot decide this one (your own request, or not your rule)."),
            rule: _t("Rule"),
            fields: _t("Fields"),
            sample: _t("For example"),
            count: _t("Requests"),
            ref: _t("Reference"),
            state: _t("State"),
            tool: _t("Tool"),
            decidedBy: _t("Decided by"),
            when: _t("When"),
            rulesLink: _t("Approval rules"),
            done: _t("Decision recorded."),
        };
    }

    get ruleCols() {
        const l = this.labels;
        return [{ key: "name", label: l.rule, bar: true }, { key: "count", label: l.count, num: true }];
    }

    get historyCols() {
        const l = this.labels;
        return [{ key: "name", label: l.ref }, { key: "state", label: l.state }, { key: "tool", label: l.tool },
            { key: "decided_by", label: l.decidedBy }, { key: "when", label: l.when }];
    }

    async decide(row, decision) {
        this.data.busy = row.id;
        try {
            await this.orm.call("mn.mcp.approval.request", decision === "approve" ? "action_approve" : "action_deny",
                [[row.id]]);
            this.notification.add(this.labels.done, { type: "success" });
        } finally {
            this.data.busy = 0;
            await this.load();
        }
    }

    openRequest(row) {
        return this.actionService.doAction({
            type: "ir.actions.act_window", res_model: "mn.mcp.approval.request", res_id: row.id,
            views: [[false, "form"]],
        });
    }

    openRules() {
        return this.actionService.doAction("mn_mcp_server.action_mcp_approval_rule");
    }
}

registry.category("actions").add("mn_mcp_approvals", McpApprovals);
