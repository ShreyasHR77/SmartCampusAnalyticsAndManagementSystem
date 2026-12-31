"""Authentication and registration routes."""
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta

import requests
from email_validator import EmailNotValidError, validate_email
from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from authlib.integrations.base_client.errors import OAuthError

from app.oauth import google
from mysql.connector import Error

from app.auth import CampusUser, bcrypt
from app.db import get_db_connection

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")


def _digest(code):
    return hmac.new(current_app.config["SECRET_KEY"].encode(), code.encode(), hashlib.sha256).hexdigest()[:10]


def _send_code(email, name, code):
    key = current_app.config["BREVO_API_KEY"]
    sender = current_app.config["MAIL_FROM"]
    if not key or not sender:
        raise RuntimeError("Brevo is not configured")
    response = requests.post(
        "https://api.brevo.com/v3/smtp/email",
        headers={"api-key": key, "accept": "application/json", "content-type": "application/json"},
        json={"sender": {"name": current_app.config["MAIL_FROM_NAME"], "email": sender},
              "to": [{"email": email, "name": name}],
              "subject": "Your Smart Campus verification code",
              "textContent": f"Your Smart Campus verification code is {code}. It expires in 10 minutes."},
        timeout=15,
    )
    response.raise_for_status()


@auth_bp.get("/google")
def google_login():
    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))
    role = request.args.get("role", "student")
    if role not in ("student", "faculty", "admin"):
        abort(400)
    session["login_role"] = role
    if not current_app.config.get("GOOGLE_CLIENT_ID") or not current_app.config.get("GOOGLE_CLIENT_SECRET"):
        flash("Google Sign-In is not configured yet.", "error")
        return redirect(url_for("auth.login", role=role))
    google_client = google.create_client("google")
    return google_client.authorize_redirect(url_for("auth.google_callback", _external=True))


@auth_bp.get("/google/callback")
def google_callback():
    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))
    try:
        google_client = google.create_client("google")
        token = google_client.authorize_access_token()
        user_info = token.get("userinfo") or google_client.userinfo()
        email = (user_info.get("email") or "").strip().lower()
        if not email or user_info.get("email_verified") is not True:
            flash("Google did not provide a verified email address.", "error")
            return redirect(url_for("auth.login", role=session.get("login_role", "student")))
        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT user_id, full_name, email, role, is_active FROM users WHERE email=%s LIMIT 1", (email,))
        row = cur.fetchone()
        cur.close()
        expected_role = session.pop("login_role", None)
        if not row or not row["is_active"]:
            flash("No active Smart Campus account matches this Google email. Register first or use your campus account.", "error")
            return redirect(url_for("auth.login", role=expected_role or "student"))
        if expected_role and row["role"] != expected_role:
            flash(f"This Google account is registered as {row['role']}. Choose the {row['role']} sign-in option.", "error")
            return redirect(url_for("auth.login"))
        login_user(CampusUser(row["user_id"], row["full_name"], row["email"], row["role"], row["is_active"]))
        return redirect(url_for("auth.dashboard"))
    except OAuthError:
        current_app.logger.warning("Google OAuth authorization failed.")
        flash("Google Sign-In could not be completed. Please try again.", "error")
    except Error:
        current_app.logger.exception("Database error during Google Sign-In.")
        flash("Campus account service is unavailable. Please try again.", "error")
    except Exception:
        current_app.logger.exception("Unexpected Google Sign-In error.")
        flash("Google Sign-In is temporarily unavailable. Please try again.", "error")
    return redirect(url_for("auth.login"))

@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))
    selected_role = request.args.get("role")
    if selected_role not in ("student", "faculty", "admin"):
        selected_role = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        expected_role = request.form.get("role", selected_role or "student")
        if expected_role not in ("student", "faculty", "admin"):
            flash("Choose a valid campus portal.", "error")
            return render_template("auth/login.html", selected_role=None), 400
        selected_role = expected_role
        if not email or not password:
            flash("Enter your email address and password.", "error")
            return render_template("auth/login.html", selected_role=selected_role), 400
        try:
            conn = get_db_connection()
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT user_id, full_name, email, password_hash, role, is_active FROM users WHERE email=%s LIMIT 1", (email,))
            row = cur.fetchone()
            cur.close()
        except Error:
            flash("Campus account service is unavailable. Please try again.", "error")
            return render_template("auth/login.html", selected_role=selected_role), 503
        if not row or not row["is_active"] or not CampusUser.verify_password(password, row["password_hash"]):
            flash("The email or password is incorrect.", "error")
            return render_template("auth/login.html", selected_role=selected_role), 401
        if row["role"] != expected_role:
            flash(f"This account is registered as {row['role']}. Select the matching sign-in option.", "error")
            return render_template("auth/login.html", selected_role=selected_role), 403
        login_user(CampusUser(row["user_id"], row["full_name"], row["email"], row["role"], row["is_active"]),
                   remember=request.form.get("remember") == "on")
        return redirect(url_for("auth.dashboard"))
    return render_template("auth/login.html", selected_role=selected_role)


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))
    selected_role = request.values.get("role", "student")
    if selected_role not in ("student", "faculty"):
        selected_role = "student"
    conn = get_db_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT course_id, course_name, course_code, department_id FROM courses ORDER BY course_name")
    courses = cur.fetchall()
    cur.execute("SELECT department_id, department_name, department_code FROM departments ORDER BY department_name")
    departments = cur.fetchall()
    cur.close()
    # The dropdown SELECT queries start an implicit transaction because the
    # connection uses autocommit=False. Finish it before starting registration.
    conn.commit()
    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "")
        phone = request.form.get("phone", "").strip() or None
        if not 2 <= len(name) <= 100 or len(password) < 10 or role not in ("student", "faculty"):
            flash("Enter valid details. Password must be at least 10 characters. Admin registration is not public.", "error")
            return render_template("auth/register.html", courses=courses, departments=departments, selected_role=selected_role), 400
        try:
            email = validate_email(email, check_deliverability=False).normalized
        except EmailNotValidError:
            flash("Enter a valid email address.", "error")
            return render_template("auth/register.html", courses=courses, departments=departments, selected_role=selected_role), 400
        cur = conn.cursor(dictionary=True)
        try:
            conn.start_transaction()
            cur.execute("SELECT user_id FROM users WHERE email=%s", (email,))
            if cur.fetchone():
                conn.rollback()
                flash("This email is already registered.", "error")
                return render_template("auth/register.html", courses=courses, departments=departments, selected_role=selected_role), 409
            if role == "student":
                course_id = request.form.get("course_id", type=int)
                roll = request.form.get("roll_number", "").strip()
                year = request.form.get("admission_year", type=int)
                semester = request.form.get("semester", type=int)
                cur.execute("SELECT department_id FROM courses WHERE course_id=%s", (course_id,))
                course = cur.fetchone()
                if not course or not roll or len(roll) > 30 or not year or not 2000 <= year <= datetime.now().year + 1 or not semester or not 1 <= semester <= 12:
                    conn.rollback()
                    flash("Enter valid course, roll number, admission year and semester.", "error")
                    return render_template("auth/register.html", courses=courses, departments=departments, selected_role=selected_role), 400
                department_id = course["department_id"]
            else:
                department_id = request.form.get("department_id", type=int)
                employee = request.form.get("employee_code", "").strip()
                designation = request.form.get("designation", "").strip()
                cur.execute("SELECT department_id FROM departments WHERE department_id=%s", (department_id,))
                if not cur.fetchone() or not employee or len(employee) > 30 or not designation or len(designation) > 80:
                    conn.rollback()
                    flash("Enter valid department, employee code and designation.", "error")
                    return render_template("auth/register.html", courses=courses, departments=departments, selected_role=selected_role), 400
            password_hash = bcrypt.generate_password_hash(password).decode("utf-8")
            cur.execute("INSERT INTO users (department_id,full_name,email,password_hash,role,is_active) VALUES (%s,%s,%s,%s,%s,FALSE)",
                        (department_id, name, email, password_hash, role))
            user_id = cur.lastrowid
            if role == "student":
                cur.execute("INSERT INTO students (user_id,course_id,roll_number,admission_year,semester,phone,date_of_birth) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                            (user_id, course_id, roll, year, semester, phone, request.form.get("date_of_birth") or None))
            else:
                cur.execute("INSERT INTO faculty (user_id,department_id,employee_code,designation,phone,date_of_joining) VALUES (%s,%s,%s,%s,%s,%s)",
                            (user_id, department_id, employee, designation, phone, request.form.get("date_of_joining") or None))
            code = f"{secrets.randbelow(1000000):06d}"
            cur.execute("INSERT INTO email_otps (user_id,otp_code,expires_at,is_verified) VALUES (%s,%s,%s,FALSE)",
                        (user_id, _digest(code), datetime.now() + timedelta(minutes=10)))
            # Commit database changes before contacting Brevo. Network calls must
            # never hold MySQL row locks open.
            conn.commit()
            session["pending_verification_email"] = email
            session["otp_attempts"] = 0
            try:
                _send_code(email, name, code)
                flash("Your account was created. Check your inbox for the verification code.", "success")
            except requests.RequestException:
                current_app.logger.exception("Brevo OTP delivery failed after account creation")
                flash("Your account is saved but the email could not be sent. Check your internet connection and use Resend code below.", "error")
            return redirect(url_for("auth.verify_otp"))
        except RuntimeError:
            conn.rollback()
            flash("Email verification is not configured. Ask the project administrator to configure Brevo.", "error")
        except Error as exc:
            conn.rollback()
            current_app.logger.warning("Registration database operation failed: %s", exc)
            flash("Account could not be created. Check the details and ensure roll or employee code is unique.", "error")
        finally:
            cur.close()
    return render_template("auth/register.html", courses=courses, departments=departments, selected_role=selected_role)


@auth_bp.post("/resend-otp")
def resend_otp():
    email = session.get("pending_verification_email")
    if not email:
        flash("Start registration before requesting a verification code.", "error")
        return redirect(url_for("auth.register"))
    conn = get_db_connection()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute("SELECT user_id, full_name FROM users WHERE email=%s AND is_active=FALSE LIMIT 1", (email,))
        user = cur.fetchone()
        if not user:
            flash("No pending account was found. Please register again.", "error")
            return redirect(url_for("auth.register"))
        code = f"{secrets.randbelow(1000000):06d}"
        cur.execute("INSERT INTO email_otps (user_id,otp_code,expires_at,is_verified) VALUES (%s,%s,%s,FALSE)",
                    (user["user_id"], _digest(code), datetime.now() + timedelta(minutes=10)))
        conn.commit()
        _send_code(email, user["full_name"], code)
        session["otp_attempts"] = 0
        flash("A new verification code has been sent.", "success")
    except requests.RequestException:
        conn.rollback()
        current_app.logger.exception("Brevo resend failed")
        flash("Brevo could not send the email. Check your internet connection and try again.", "error")
    except (Error, RuntimeError):
        conn.rollback()
        current_app.logger.exception("OTP resend operation failed")
        flash("Could not resend the verification code. Please try again.", "error")
    finally:
        cur.close()
    return redirect(url_for("auth.verify_otp"))


@auth_bp.route("/verify", methods=["GET", "POST"])
def verify_otp():
    email = session.get("pending_verification_email")
    if not email:
        flash("Start registration before email verification.", "error")
        return redirect(url_for("auth.register"))
    if request.method == "POST":
        if session.get("otp_attempts", 0) >= 5:
            flash("Too many incorrect attempts. Contact campus support.", "error")
            return render_template("auth/verify_otp.html", email=email), 429
        code = request.form.get("otp", "").strip()
        if len(code) != 6 or not code.isdigit():
            flash("Enter the six-digit code.", "error")
            return render_template("auth/verify_otp.html", email=email), 400
        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)
        try:
            cur.execute("""SELECT o.otp_id,o.user_id,o.otp_code,o.expires_at,o.is_verified
                           FROM email_otps o JOIN users u ON u.user_id=o.user_id
                           WHERE u.email=%s AND u.is_active=FALSE
                           ORDER BY o.created_at DESC,o.otp_id DESC LIMIT 1""", (email,))
            row = cur.fetchone()
            if not row or row["is_verified"] or row["expires_at"] < datetime.now() or not hmac.compare_digest(row["otp_code"], _digest(code)):
                session["otp_attempts"] = session.get("otp_attempts", 0) + 1
                flash("That code is incorrect or expired.", "error")
                return render_template("auth/verify_otp.html", email=email), 400
            cur.execute("UPDATE email_otps SET is_verified=TRUE WHERE otp_id=%s", (row["otp_id"],))
            cur.execute("UPDATE users SET is_active=TRUE WHERE user_id=%s", (row["user_id"],))
            conn.commit()
            session.pop("pending_verification_email", None)
            session.pop("otp_attempts", None)
            flash("Email verified. You can now sign in.", "success")
            return redirect(url_for("auth.login"))
        except Error:
            conn.rollback()
            flash("Verification is temporarily unavailable.", "error")
            return render_template("auth/verify_otp.html", email=email), 503
        finally:
            cur.close()
    return render_template("auth/verify_otp.html", email=email)


@auth_bp.get("/dashboard")
@login_required
def dashboard():
    """Send each account type to its own role-specific workspace."""
    from datetime import date

    if current_user.role == "faculty":
        return redirect(url_for("faculty.dashboard"))
    if current_user.role == "admin":
        return redirect(url_for("admin.dashboard"))
    if current_user.role != "student":
        abort(403)

    dashboard_data = {
        "profile": None,
        "attendance": {"total": 0, "attended": 0, "percentage": None},
        "performance": {"count": 0, "average": None},
        "recent_results": [],
        "subjects": [],
        "timetable": [],
        "announcements": [],
        "notifications": [],
        "today_name": date.today().strftime("%A"),
        "now": datetime.now(),
    }

    if current_user.role == "student":
        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)
        try:
            cur.execute(
                """SELECT s.student_id, s.roll_number, s.semester, s.admission_year, c.course_id,
                          c.course_name, c.course_code, d.department_name
                   FROM students s
                   JOIN courses c ON c.course_id=s.course_id
                   JOIN departments d ON d.department_id=c.department_id
                   WHERE s.user_id=%s LIMIT 1""",
                (current_user.id,),
            )
            profile = cur.fetchone()
            dashboard_data["profile"] = profile

            if profile:
                student_id = profile["student_id"]
                cur.execute(
                    "SELECT subject_id,subject_name,subject_code,credits FROM subjects WHERE course_id=%s AND semester=%s ORDER BY subject_name",
                    (profile["course_id"], profile["semester"]),
                )
                dashboard_data["subjects"] = cur.fetchall()
                cur.execute(
                    """SELECT COUNT(ar.attendance_id) AS total,
                              COALESCE(SUM(ar.status IN ('present','late')),0) AS attended,
                              ROUND(100.0 * SUM(ar.status IN ('present','late')) /
                                    NULLIF(COUNT(ar.attendance_id),0),1) AS percentage
                       FROM attendance_records ar
                       WHERE ar.student_id=%s""",
                    (student_id,),
                )
                dashboard_data["attendance"] = cur.fetchone()

                cur.execute(
                    """SELECT COUNT(*) AS count,
                              ROUND(AVG(100.0 * er.marks_obtained / NULLIF(es.max_marks,0)),1) AS average
                       FROM exam_results er
                       JOIN exam_subjects es ON es.exam_subject_id=er.exam_subject_id
                       WHERE er.student_id=%s""",
                    (student_id,),
                )
                dashboard_data["performance"] = cur.fetchone()

                cur.execute(
                    """SELECT sub.subject_name, sub.subject_code, e.exam_name,
                              er.marks_obtained, es.max_marks, er.grade, er.published_at
                       FROM exam_results er
                       JOIN exam_subjects es ON es.exam_subject_id=er.exam_subject_id
                       JOIN examinations e ON e.exam_id=es.exam_id
                       JOIN subjects sub ON sub.subject_id=es.subject_id
                       WHERE er.student_id=%s
                       ORDER BY er.published_at DESC, es.exam_date DESC
                       LIMIT 5""",
                    (student_id,),
                )
                dashboard_data["recent_results"] = cur.fetchall()

                cur.execute(
                    """SELECT tt.day_of_week, DATE_FORMAT(tt.start_time,'%h:%i %p') AS start_label,
                              DATE_FORMAT(tt.end_time,'%h:%i %p') AS end_label,
                              sub.subject_name, sub.subject_code,
                              fu.full_name AS faculty_name,
                              cl.room_number, cl.building
                       FROM timetable tt
                       JOIN subjects sub ON sub.subject_id=tt.subject_id
                       JOIN faculty f ON f.faculty_id=tt.faculty_id
                       JOIN users fu ON fu.user_id=f.user_id
                       JOIN classrooms cl ON cl.classroom_id=tt.classroom_id
                       WHERE tt.course_id=%s AND tt.semester=%s
                       ORDER BY FIELD(tt.day_of_week,'Monday','Tuesday','Wednesday',
                                      'Thursday','Friday','Saturday'), tt.start_time
                       LIMIT 12""",
                    (profile["course_id"], profile["semester"]),
                )
                dashboard_data["timetable"] = cur.fetchall()

            cur.execute(
                """SELECT title, message, audience, published_at
                   FROM announcements
                   WHERE audience IN ('all','students')
                     AND (expires_at IS NULL OR expires_at >= NOW())
                   ORDER BY published_at DESC LIMIT 4"""
            )
            dashboard_data["announcements"] = cur.fetchall()

            cur.execute(
                """SELECT title, message, is_read, created_at
                   FROM notifications WHERE user_id=%s
                   ORDER BY created_at DESC LIMIT 5""",
                (current_user.id,),
            )
            dashboard_data["notifications"] = cur.fetchall()
            conn.commit()
        except Error:
            conn.rollback()
            current_app.logger.exception("Student dashboard data could not be loaded")
            flash("Some campus information could not be loaded. Please refresh in a moment.", "error")
        finally:
            cur.close()

    return render_template("auth/dashboard.html", data=dashboard_data)


@auth_bp.post("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("main.home"))
