"""Application factory for Smart Campus."""

from flask import Flask
from flask_login import LoginManager

from app.auth import CampusUser, bcrypt
from app.config import Config
from app.db import close_db_connection, get_db_connection
from app.oauth import init_oauth
from app.routes.auth import auth_bp
from app.routes.admin import admin_bp
from app.routes.faculty import faculty_bp
from app.routes.main import main_bp

login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.login_message = "Please sign in to access your campus workspace."
login_manager.login_message_category = "error"


@login_manager.user_loader
def load_user(user_id):
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        cursor.execute(
            "SELECT user_id, full_name, email, role, is_active FROM users WHERE user_id = %s",
            (user_id,),
        )
        row = cursor.fetchone()
        cursor.close()
        if row and row["is_active"]:
            return CampusUser(row["user_id"], row["full_name"], row["email"], row["role"], row["is_active"])
    except Exception:
        return None
    return None


def create_app(config_class=Config):
    app = Flask(
        __name__,
        instance_relative_config=True,
        template_folder="../templates",
        static_folder="../static",
    )
    app.config.from_object(config_class)

    bcrypt.init_app(app)
    init_oauth(app)
    login_manager.init_app(app)
    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(faculty_bp)
    app.teardown_appcontext(close_db_connection)

    return app
