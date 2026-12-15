# FJM Odoo 20

Odoo 20 Docker & CI/CD setup for Dokploy.

## Structure

- `custom_addons/`: custom Odoo 20 modules (copied into `/opt/odoo/custom_addons`)
- `config/odoo.conf`: Odoo runtime configuration (`proxy_mode = True`)
- `Dockerfile`: extends `odoo:20.0` with `requirements.txt` and `custom_addons/`
- `docker-compose.yml`: Odoo 20 + PostgreSQL 16 with persistent volumes
- `.github/workflows/ci.yml`: Compose validation, Python syntax check, and Docker build test
