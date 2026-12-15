# -*- coding: utf-8 -*-
{
    "name": "Odoo MCP Server | Free | Claude, ChatGPT, Copilot, Gemini AI Agents | Approvals, Undo, Audit",
    "version": "20.0.5.0.0",
    "category": "Productivity",
    "summary": "Free Odoo 20 MCP server (Model Context Protocol) for Claude, ChatGPT, Copilot, Gemini and "
               "Cursor AI agents: approvals, change journal with undo, in-chat views, OAuth and company sign-in, "
               "PII shield, usage budgets and a hash-chained audit log.",
    "description": """
Odoo MCP Server
===============
Let AI work in Odoo, and keep the last word. Claude, ChatGPT, Copilot, Gemini and Cursor connect to your own Odoo 20
through one Model Context Protocol (MCP) endpoint. They act as the Odoo user behind the key, inside that user's access
rights and record rules, and every call is checked, recorded and can be stopped before it changes anything.

* Endpoint ``/mn_mcp`` (Streamable HTTP, with SSE framing inside Streamable HTTP for streamed responses). MCP revisions
  2024-11-05 to 2026-07-28, negotiated per request. ``/mcp`` is kept as an alias for 19.0 connector URLs only while no
  other MCP server is installed, so the module is designed to run beside Odoo Enterprise's own MCP server.
* Approvals: rules by model, operation, record count, amount, company and team decide allow, confirm in the chat, send
  to an approver or deny. The requester never decides their own request; an approved call runs once, as the
  requester, with the exact arguments that were approved.
* Change journal: before and after values per field and per record, grouped by AI session. Undo one record or a whole
  session; the plan is refused with its reason when a record was edited since, is posted or locked, or was deleted.
* In-chat views for AI clients that support MCP Apps (list, record card, pivot, chart, approval card); plain text for
  the others.
* Sign-in: scoped API keys, OAuth 2.1 with PKCE, client credentials for headless agents, and company identity
  providers that issue ID-JAG assertions.
* Response shield: card numbers, IBANs, national IDs, phones and e-mails masked, dropped or flagged per field and per
  key; heuristic prompt-injection screening of free text (it reduces risk, it cannot catch everything).
* Usage and budgets per key, user or company: calls, errors, latency and estimated tokens (estimates, not an invoice).
* SHA-256 hash-chained, append-only audit log with a chain check, PDF evidence packs and exports to OpenTelemetry,
  Splunk HEC or a signed webhook (simulated until external calls are switched on).
* Tool search, tool bundles and skills to keep the AI's context small; business glossary, metrics and model hints.
* Connect wizard for Claude, ChatGPT, Microsoft Copilot Studio, VS Code with GitHub Copilot, Gemini CLI and Cursor;
  self-service keys at ``/my/mcp``; Server Card; security webhooks; Home and cockpits; English and Arabic.
* Tasks and Events are beta and off by default.

License LGPL-3, free. Built for Odoo 20.0 Community; depends only on base, web, mail, bus and portal.
    """,
    "author": "Moaz Nabil",
    "website": "https://moaaznabil.com/en/apps/odoo-mcp-server",
    "support": "moaaznaabilali@gmail.com",
    "license": "LGPL-3",
    "depends": ["base", "web", "mail", "bus", "portal"],
    "data": [
        "security/groups.xml",
        "security/core/ir.access.csv",
        "data/sequences.xml",
        "data/config_data.xml",
        "data/cron.xml",
        "data/prompts_data.xml",
        "data/portal_entry_data.xml",
        "views/mcp_api_key_views.xml",
        "views/oauth_templates.xml",
        "views/mcp_oauth_views.xml",
        "views/mcp_tool_views.xml",
        "views/mcp_semantic_views.xml",
        "views/mcp_playground_views.xml",
        "views/portal_templates.xml",
        "views/mcp_audit_views.xml",
        "views/mcp_prompt_views.xml",
        "views/res_config_settings_views.xml",
        "views/menus.xml",
        "security/identity/ir.access.csv",
        "views/identity_idp_views.xml",
        "security/governance/ir.access.csv",
        "data/governance_data.xml",
        "views/governance_views.xml",
        "security/agentux/ir.access.csv",
        "data/agentux_bundles.xml",
        "data/agentux_skills.xml",
        "views/agentux_connect_views.xml",
        "views/agentux_bundle_views.xml",
        "views/agentux_skill_views.xml",
        "views/agentux_menus.xml",
        "security/shield/ir.access.csv",
        "data/shield_data.xml",
        "views/shield_rule_views.xml",
        "views/shield_export_views.xml",
        "views/shield_evidence_views.xml",
        "views/shield_menus.xml",
        "security/usage/ir.access.csv",
        "data/usage_cron.xml",
        "views/usage_day_views.xml",
        "views/usage_budget_views.xml",
        "views/usage_task_views.xml",
        "views/usage_settings_views.xml",
        "views/usage_menus.xml",
        "views/glass_views.xml",
    ],
    "demo": [
        "demo/mcp_demo.xml",
    ],
    "assets": {
        "web.assets_backend": [
            "mn_mcp_server/static/src/core/_tokens.scss",
            "mn_mcp_server/static/src/core/icons.js",
            "mn_mcp_server/static/src/core/echarts.js",
            "mn_mcp_server/static/src/core/registry.js",
            "mn_mcp_server/static/src/core/glass.js",
            "mn_mcp_server/static/src/core/glass.xml",
            "mn_mcp_server/static/src/core/views.scss",
            "mn_mcp_server/static/src/home/home.js",
            "mn_mcp_server/static/src/home/home.xml",
            "mn_mcp_server/static/src/home/home.scss",
            "mn_mcp_server/static/src/cockpits/monitor.js",
            "mn_mcp_server/static/src/cockpits/monitor.xml",
            "mn_mcp_server/static/src/cockpits/monitor.scss",
            "mn_mcp_server/static/src/cockpits/usage.js",
            "mn_mcp_server/static/src/cockpits/usage.xml",
            "mn_mcp_server/static/src/cockpits/usage.scss",
            "mn_mcp_server/static/src/cockpits/cockpits.scss",
            "mn_mcp_server/static/src/cockpits/approvals.js",
            "mn_mcp_server/static/src/cockpits/approvals.xml",
            "mn_mcp_server/static/src/cockpits/security.js",
            "mn_mcp_server/static/src/cockpits/security.xml",
            "mn_mcp_server/static/src/cockpits/connections.js",
            "mn_mcp_server/static/src/cockpits/connections.xml",
        ],
        "web.assets_frontend": [
            "mn_mcp_server/static/src/core/_tokens.scss",
            "mn_mcp_server/static/src/frontend/frontend.scss",
        ],
    },
    "images": ["static/description/banner.png"],
    "post_init_hook": "post_init_hook",
    "installable": True,
    "application": True,
    "auto_install": False,
}
