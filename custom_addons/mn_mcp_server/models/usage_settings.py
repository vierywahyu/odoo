# -*- coding: utf-8 -*-
"""Settings of lane L5: the Beta switch (Tasks + Events, off by default) and the task batching knobs."""
from odoo import fields, models


class ResConfigSettings(models.TransientModel):
    _inherit = "res.config.settings"

    mcp_beta = fields.Boolean(
        string="Beta: Tasks and Events", config_parameter="mn_mcp.beta", default=False,
        help="Off by default. On: long bulk calls can run as background tasks (MCP Tasks extension and the "
             "odoo_task_* tools) and agents can subscribe to record events (odoo_events_* tools). Both MCP "
             "extensions are still Beta in the specification.")
    mcp_task_threshold = fields.Integer(
        string="Run as a task over N records", config_parameter="mn_mcp.task_threshold", default=200,
        help="A client that supports the Tasks extension gets a task instead of a long wait when odoo_write, "
             "odoo_unlink or odoo_create_many touches more records than this.")
    mcp_task_chunk = fields.Integer(
        string="Task batch size", config_parameter="mn_mcp.task_chunk", default=50,
        help="Records per batch; progress is reported and cancel is checked between batches.")
