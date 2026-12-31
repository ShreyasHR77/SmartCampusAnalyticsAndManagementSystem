"""Email and password authentication routes."""

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_user, logout_user
from mysql.connector import Error

from app.auth import CampusUser, bcrypt
from app.db import get_db_connection

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Enter your email address and password.", "error")
            return render_template("auth/login.html")

        try:
            connection = get_db_connection()
            cursor = connection.cursor(dictionary=True)
            cursor.execute(
                """SELECT user_id, full_name, email, password_hash, role, is_active
                   FROM users WHERE email = %s LIMIT 1""",
                (email,),
            )
            row = cursor.fetchone()
            cursor.close()
        except Error:
            flash("We couldn't connect to the campus account service. Please try again.", "error")
            return render_template("auth/login.html"), 503

        if not row or not row["is_active"] or not CampusUser.verify_password(password, row["password_hash"]):
            flash("The email or password is incorrect.", "error")
            return render_template("auth/login.html"), 401

        user = CampusUser(row["user_id"], row["full_name"], row["email"], row["role"], row["is_active"])
        login_user(user, remember=request.form.get("remember") == "on")
        return redirect(url_for("auth.dashboard"))

    return render_template("auth/login.html")


@auth_bp.get("/dashboard")
def dashboard():
    from flask_login import login_required
    return _dashboard()


@login_required
def _dashboard():
    return render_template("auth/dashboard.html")


@auth_bp.post("/logout")
def logout():
    if current_user.is_authenticated:
        logout_user()
    return redirect(url_for("main.home"))
