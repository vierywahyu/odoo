# -*- coding: utf-8 -*-
"""Events (beta, plan D7; Settings > MCP > Beta): an agent subscribes to Odoo changes and polls them, or has them
pushed to a webhook.

No core model is patched. Each subscription is SCANNED: a search on its model, run as the key's user
(``env(user=key.user_id, su=False)``, the key must allow the model and read), with the subscription's domain and a
``create_date`` / ``write_date`` cursor:

* ``create``: records created since the cursor;
* ``write``: records written since the cursor (one event per distinct ``write_date``);
* ``state``: records written since the cursor that now match ``state_field = state_value``; one event each time a
  record ENTERS that value (approximate: a record that leaves and re-enters the value between two scans is seen once).

The cursor keeps a 2-minute overlap and events are de-duplicated, so a transaction that commits late is not missed.
Delivery: ``poll`` (tool ``odoo_events_poll`` scans first, then returns and marks the undelivered events) or
``webhook`` (cron "MCP: deliver events", through ``mn.mcp.connector._mcp_call("event", url, payload)``; simulator
unless Settings > External calls is on). The Events extension's own wire methods are not final (Beta): tools are the
surface for now.
"""
import ast
from datetime import timedelta

from odoo import _, api, fields, models
from odoo.exceptions import AccessError, ValidationError

OVERLAP = timedelta(minutes=2)
SCAN_LIMIT = 500


class McpEventSub(models.Model):
    _name = "mn.mcp.event.sub"
    _description = "MCP event subscription (beta)"
    _order = "id desc"

    name = fields.Char(required=True)
    active = fields.Boolean(default=True)
    api_key_id = fields.Many2one("mn.mcp.api_key", string="Key", required=True, ondelete="cascade", index=True)
    user_id = fields.Many2one(related="api_key_id.user_id", store=True, index=True, string="Runs as")
    company_id = fields.Many2one(related="api_key_id.company_id", store=True, index=True)
    model_name = fields.Char(string="Model", required=True)
    trigger = fields.Selection([("create", "Created"), ("write", "Updated"), ("state", "Entered a value")],
                               required=True, default="create")
    domain = fields.Char(default="[]", help="Only records matching this domain (evaluated as the key's user).")
    state_field = fields.Char(help="Field watched by the 'Entered a value' trigger, e.g. state.")
    state_value = fields.Char(help="Value that raises the event, e.g. posted.")
    delivery = fields.Selection([("poll", "Poll (odoo_events_poll)"), ("webhook", "Webhook")], required=True,
                                default="poll")
    webhook_url = fields.Char(string="Webhook URL")
    last_scan = fields.Datetime(readonly=True, copy=False)
    event_ids = fields.One2many("mn.mcp.event", "sub_id", string="Events")
    pending_count = fields.Integer(compute="_compute_pending", string="Undelivered")

    def _compute_pending(self):
        groups = dict(self.env["mn.mcp.event"]._read_group(
            [("sub_id", "in", self.ids), ("delivered", "=", False)], ["sub_id"], ["__count"]))
        for rec in self:
            rec.pending_count = groups.get(rec, 0)

    @api.constrains("model_name", "trigger", "state_field", "domain", "delivery", "webhook_url")
    def _check_sub(self):
        for rec in self:
            if rec.model_name not in self.env:
                raise ValidationError(_("Model %(model)s does not exist.", model=rec.model_name))
            if rec.trigger == "state" and (not rec.state_field or rec.state_field not in self.env[rec.model_name]):
                raise ValidationError(_("The 'Entered a value' trigger needs an existing field."))
            rec._mcp_domain()
            if rec.delivery == "webhook" and not (rec.webhook_url or "").startswith(("https://", "http://")):
                raise ValidationError(_("A webhook subscription needs an http(s) URL."))

    def _mcp_domain(self):
        self.ensure_one()
        try:
            dom = ast.literal_eval(self.domain or "[]")
        except (ValueError, SyntaxError):
            raise ValidationError(_("The domain is not a valid list.")) from None
        if not isinstance(dom, list):
            raise ValidationError(_("The domain must be a list."))
        return dom

    # ------------------------------------------------------------------ scan
    def _mcp_scan(self):
        """Detect new events of these subscriptions (as each key's user). Returns the events created."""
        Event = self.env["mn.mcp.event"].sudo()
        created = Event.browse()
        now = self.env.cr.now()
        for sub in self.sudo():
            key = sub.api_key_id
            if not sub.active or key.state != "active" or not key.perm_read or not key.is_model_allowed(
                    sub.model_name) or sub.model_name not in self.env:
                continue
            since = sub.last_scan or sub.create_date
            Model = self.env(user=key.user_id.id, su=False)[sub.model_name]
            base = sub._mcp_domain()
            stamp = "create_date" if sub.trigger == "create" else "write_date"
            domain = base + [(stamp, ">=", fields.Datetime.to_string(since))]
            if sub.trigger == "state":
                domain.append((sub.state_field, "=", sub.state_value))
            try:
                records = Model.search(domain, order="%s, id" % stamp, limit=SCAN_LIMIT)
            except (AccessError, ValueError):
                continue  # the key's user may not read the model (or the domain names an unknown field)
            if records:
                seen = {}
                for row in Event.search_read([("sub_id", "=", sub.id), ("res_id", "in", records.ids)],
                                             ["res_id", "value"], order="id"):
                    seen[row["res_id"]] = row["value"]  # the last event value per record
                vals = []
                for rec in records:
                    if sub.trigger == "create":
                        if rec.id in seen:
                            continue
                        value = fields.Datetime.to_string(rec.create_date)
                    elif sub.trigger == "write":
                        value = fields.Datetime.to_string(rec.write_date)
                        if seen.get(rec.id) == value:
                            continue
                    else:
                        value = str(sub.state_value)
                        if seen.get(rec.id) == value:
                            continue
                    vals.append({"sub_id": sub.id, "res_model": sub.model_name, "res_id": rec.id,
                                 "kind": sub.trigger, "value": value, "at": rec[stamp]})
                if vals:
                    created |= Event.create(vals)
            sub.last_scan = max(since, now - OVERLAP) if since else now - OVERLAP
        return created

    @api.model
    def _cron_scan_deliver(self):
        if not self.env["ir.config_parameter"].sudo().get_bool("mn_mcp.beta", False):
            return 0
        subs = self.sudo().search([("active", "=", True)])
        subs._mcp_scan()
        return subs.filtered(lambda s: s.delivery == "webhook")._mcp_deliver()

    def _mcp_deliver(self, batch=100):
        """Push undelivered events of webhook subscriptions; an event is marked delivered only on success."""
        sent = 0
        Connector = self.env["mn.mcp.connector"]
        for sub in self.sudo():
            events = sub.event_ids.filtered(lambda e: not e.delivered).sorted("id")[:batch]
            if not events:
                continue
            res = Connector._mcp_call("event", sub.webhook_url, {
                "subscription": sub.id, "name": sub.name, "model": sub.model_name, "trigger": sub.trigger,
                "events": [e._mcp_dict() for e in events]})
            if res.get("ok"):
                events.write({"delivered": True, "delivered_at": fields.Datetime.now(),
                              "delivery_status": "simulated" if res.get("simulated") else str(res.get("status"))})
                sent += len(events)
            else:
                events.write({"delivery_status": (res.get("error") or str(res.get("status")))[:64]})
        return sent

    # ------------------------------------------------------------------ tools
    @api.model
    def _mcp_subscribe(self, key, arguments):
        model = (arguments.get("model") or "").strip()
        if not key.is_model_allowed(model) or not key.perm_read:
            return None
        count = self.sudo().search_count([("api_key_id", "=", key.id)])
        if count >= 20:
            raise ValidationError(_("A key may hold at most 20 event subscriptions."))
        domain = arguments.get("domain") or []
        domain = [tuple(t) if isinstance(t, list) else t for t in domain] if isinstance(domain, list) else []
        return self.sudo().create({
            "name": arguments.get("name") or "%s %s" % (model, arguments.get("trigger") or "create"),
            "api_key_id": key.id, "model_name": model, "trigger": arguments.get("trigger") or "create",
            "domain": repr(domain),
            "state_field": arguments.get("state_field") or False,
            "state_value": str(arguments["state_value"]) if arguments.get("state_value") is not None else False,
            "delivery": "poll",
        })

    @api.model
    def _mcp_poll(self, key, subscription_id=None, limit=100):
        domain = [("api_key_id", "=", key.id), ("delivery", "=", "poll")]
        if subscription_id:
            domain.append(("id", "=", int(subscription_id)))
        subs = self.sudo().search(domain)
        subs._mcp_scan()
        events = self.env["mn.mcp.event"].sudo().search(
            [("sub_id", "in", subs.ids), ("delivered", "=", False)], order="id", limit=max(1, min(int(limit), 500)))
        out = [e._mcp_dict() for e in events]
        events.write({"delivered": True, "delivered_at": fields.Datetime.now(), "delivery_status": "polled"})
        more = bool(self.env["mn.mcp.event"].sudo().search_count(
            [("sub_id", "in", subs.ids), ("delivered", "=", False)], limit=1))
        return {"events": out, "ids": [e["res_id"] for e in out], "count": len(out), "more": more,
                "subscriptions": [{"id": s.id, "name": s.name, "model": s.model_name, "trigger": s.trigger}
                                  for s in subs]}


class McpEvent(models.Model):
    _name = "mn.mcp.event"
    _description = "MCP event (beta)"
    _order = "id desc"

    sub_id = fields.Many2one("mn.mcp.event.sub", string="Subscription", required=True, ondelete="cascade",
                             index=True)
    user_id = fields.Many2one(related="sub_id.user_id", store=True, index=True)
    company_id = fields.Many2one(related="sub_id.company_id", store=True, index=True)
    res_model = fields.Char(string="Model", required=True)
    res_id = fields.Integer(string="Record id", required=True, index=True)
    kind = fields.Selection([("create", "Created"), ("write", "Updated"), ("state", "Entered a value")],
                            required=True)
    value = fields.Char()
    at = fields.Datetime(string="Changed at")
    delivered = fields.Boolean(index=True, readonly=True)
    delivered_at = fields.Datetime(readonly=True)
    delivery_status = fields.Char(readonly=True)

    def _mcp_dict(self):
        self.ensure_one()
        return {"id": self.id, "subscription": self.sub_id.id, "model": self.res_model, "res_id": self.res_id,
                "kind": self.kind, "value": self.value or "",
                "at": fields.Datetime.to_string(self.at).replace(" ", "T") + "Z" if self.at else None}
