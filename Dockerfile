FROM odoo:20.0

USER root

COPY requirements.txt /tmp/requirements.txt
RUN grep -vE '^\s*(#|$)' /tmp/requirements.txt >/dev/null 2>&1 \
    && pip3 install --break-system-packages --no-cache-dir -r /tmp/requirements.txt \
    || true \
    && rm -f /tmp/requirements.txt

COPY --chown=odoo:odoo ./custom_addons /opt/odoo/custom_addons
COPY --chown=odoo:odoo ./config/odoo.conf /etc/odoo/odoo.conf

USER odoo
