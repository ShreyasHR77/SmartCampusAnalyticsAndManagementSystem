"""Google OAuth client setup."""

from authlib.integrations.flask_client import OAuth

google = OAuth()


def init_oauth(app):
    google.init_app(app)
    google.register(
        name="google",
        client_id=app.config.get("GOOGLE_CLIENT_ID"),
        client_secret=app.config.get("GOOGLE_CLIENT_SECRET"),
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={"scope": "openid email profile"},
    )
