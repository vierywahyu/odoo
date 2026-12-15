from . import models
from . import controllers


def post_init_hook(env):
    """Mint the confirmation-signing secret before anything can ask for it.

    ``confirm._secret()`` generates one lazily on first use. On a brand-new database that first use is inside a
    live request, and a read-only request that writes is REPLAYED, so the state handed to the client can be signed
    with a secret that the replay then overwrites. Creating it at install removes the window.
    """
    import secrets
    params = env["ir.config_parameter"].sudo()
    if not params.get_str("mn_mcp.confirm_secret"):
        params.set_str("mn_mcp.confirm_secret", secrets.token_urlsafe(48))
