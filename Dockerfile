FROM odoo:20.0

USER root

COPY requirements.txt /tmp/requirements.txt
RUN grep -vE '^\s*(#|$)' /tmp/requirements.txt >/dev/null 2>&1 \
    && pip3 install --break-system-packages --no-cache-dir -r /tmp/requirements.txt \
    || true \
    && rm -f /tmp/requirements.txt

COPY ./scripts/custom-entrypoint.sh /usr/local/bin/custom-entrypoint.sh
COPY ./scripts/sync_addons.py /usr/local/bin/sync_addons.py
RUN sed -i 's/\r$//' /usr/local/bin/custom-entrypoint.sh /usr/local/bin/sync_addons.py \
    && chmod +x /usr/local/bin/custom-entrypoint.sh /usr/local/bin/sync_addons.py

COPY --chown=odoo:odoo ./custom_addons /opt/odoo/custom_addons
COPY --chown=odoo:odoo ./config/odoo.conf /etc/odoo/odoo.conf

USER odoo

ENTRYPOINT ["/usr/local/bin/custom-entrypoint.sh"]
CMD ["odoo"]
