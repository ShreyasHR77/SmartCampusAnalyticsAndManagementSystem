"""Application factory for Smart Campus."""

from flask import Flask

from app.config import Config
from app.db import close_db_connection
from app.routes.main import main_bp


def create_app(config_class=Config):
    # Templates and static assets live at the project root, beside the app package.
    app = Flask(
        __name__,
        instance_relative_config=True,
        template_folder="../templates",
        static_folder="../static",
    )
    app.config.from_object(config_class)

    app.register_blueprint(main_bp)
    app.teardown_appcontext(close_db_connection)

    return app
