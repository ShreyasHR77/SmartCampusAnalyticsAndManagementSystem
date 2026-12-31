"""Administrator-only campus management workspace."""
from functools import wraps
from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from mysql.connector import Error
from app.db import get_db_connection

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if current_user.role != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


@admin_bp.route("/dashboard", methods=["GET", "POST"])
@admin_required
def dashboard():
    conn = get_db_connection()
    cur = conn.cursor(dictionary=True)
    data = {"stats": {}, "departments": [], "courses": [], "subjects": [],
            "faculty": [], "assignments": [], "announcements": []}
    try:
        if request.method == "POST":
            action = request.form.get("action")
            if action == "assign_subject":
                faculty_id = request.form.get("faculty_id", type=int)
                subject_id = request.form.get("subject_id", type=int)
                academic_year = request.form.get("academic_year", "").strip()
                if not faculty_id or not subject_id or len(academic_year) != 9 or academic_year[4] != "-":
                    flash("Choose a faculty member, subject and valid academic year (YYYY-YYYY).", "error")
                else:
                    cur.execute("SELECT faculty_id FROM faculty WHERE faculty_id=%s", (faculty_id,))
                    faculty_exists = cur.fetchone()
                    cur.execute("SELECT subject_id FROM subjects WHERE subject_id=%s", (subject_id,))
                    subject_exists = cur.fetchone()
                    if not faculty_exists or not subject_exists:
                        flash("The selected faculty member or subject does not exist.", "error")
                    else:
                        cur.execute(
                            """INSERT INTO faculty_subjects (faculty_id,subject_id,academic_year)
                               VALUES (%s,%s,%s)
                               ON DUPLICATE KEY UPDATE academic_year=VALUES(academic_year)""",
                            (faculty_id, subject_id, academic_year))
                        conn.commit()
                        flash("Subject assignment saved.", "success")
            elif action == "publish_announcement":
                title = request.form.get("title", "").strip()
                message = request.form.get("message", "").strip()
                audience = request.form.get("audience", "all")
                if not title or len(title) > 150 or not message or audience not in ("all", "students", "faculty"):
                    flash("Enter a title, message and valid audience.", "error")
                else:
                    cur.execute(
                        "INSERT INTO announcements (user_id,title,message,audience) VALUES (%s,%s,%s,%s)",
                        (current_user.id, title, message, audience))
                    conn.commit()
                    flash("Announcement published.", "success")
            else:
                abort(400)

        for key, query in {
            "departments": "SELECT department_id,department_name,department_code FROM departments ORDER BY department_name",
            "courses": "SELECT course_id,course_name,course_code FROM courses ORDER BY course_name",
            "subjects": """SELECT sub.subject_id,sub.subject_name,sub.subject_code,sub.semester,c.course_code
                           FROM subjects sub JOIN courses c ON c.course_id=sub.course_id
                           ORDER BY c.course_code,sub.semester,sub.subject_name""",
            "faculty": """SELECT f.faculty_id,f.employee_code,f.designation,u.full_name,d.department_name
                          FROM faculty f JOIN users u ON u.user_id=f.user_id
                          JOIN departments d ON d.department_id=f.department_id
                          WHERE u.is_active=1 ORDER BY u.full_name""",
            "assignments": """SELECT fs.faculty_subject_id,fs.academic_year,u.full_name,
                              f.employee_code,sub.subject_name,sub.subject_code
                              FROM faculty_subjects fs JOIN faculty f ON f.faculty_id=fs.faculty_id
                              JOIN users u ON u.user_id=f.user_id
                              JOIN subjects sub ON sub.subject_id=fs.subject_id
                              ORDER BY fs.academic_year DESC,u.full_name""",
            "announcements": """SELECT title,message,audience,published_at FROM announcements
                                ORDER BY published_at DESC LIMIT 6"""
        }.items():
            cur.execute(query)
            data[key] = cur.fetchall()

        for key, query in {
            "students": "SELECT COUNT(*) AS n FROM students",
            "faculty": "SELECT COUNT(*) AS n FROM faculty",
            "courses": "SELECT COUNT(*) AS n FROM courses",
            "subjects": "SELECT COUNT(*) AS n FROM subjects",
            "departments": "SELECT COUNT(*) AS n FROM departments",
            "sessions": "SELECT COUNT(*) AS n FROM attendance_sessions",
        }.items():
            cur.execute(query)
            data["stats"][key] = cur.fetchone()["n"]
        conn.commit()
    except Error:
        conn.rollback()
        current_app.logger.exception("Admin dashboard database operation failed")
        flash("Campus management data could not be loaded. Please refresh.", "error")
    finally:
        cur.close()
    return render_template("admin/dashboard.html", data=data)
