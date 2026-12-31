"""MySQL connection helpers for the Flask application."""

from flask import current_app, g
import mysql.connector


def get_db_connection():
    """Return one MySQL connection for the current request context."""
    if "db_connection" not in g:
        g.db_connection = mysql.connector.connect(
            host=current_app.config["DB_HOST"],
            port=current_app.config["DB_PORT"],
            database=current_app.config["DB_NAME"],
            user=current_app.config["DB_USER"],
            password=current_app.config["DB_PASSWORD"],
            connection_timeout=10,
            autocommit=False,
        )

    return g.db_connection


def close_db_connection(_error=None):
    """Close the request's MySQL connection, if one was opened."""
    connection = g.pop("db_connection", None)
    if connection is not None and connection.is_connected():
        connection.close()
