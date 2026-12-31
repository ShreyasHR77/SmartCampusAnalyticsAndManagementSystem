"""Administrator-only campus management workspace."""
from functools import wraps
import secrets
from datetime import date
from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from mysql.connector import Error
from app.db import get_db_connection
from app.auth import bcrypt

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if current_user.role != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def _clean(value, limit=100):
    return (value or "").strip()[:limit]


def _new_account(cur, name, email, role, department_id=None):
    email = _clean(email, 150).lower()
    name = _clean(name)
    if not name or "@" not in email:
        raise ValueError("Enter a valid full name and email address.")
    cur.execute("SELECT user_id FROM users WHERE email=%s", (email,))
    if cur.fetchone():
        raise ValueError("That email address is already registered.")
    temporary_password = secrets.token_urlsafe(12)
    password_hash = bcrypt.generate_password_hash(temporary_password).decode("utf-8")
    cur.execute(
        "INSERT INTO users (department_id,full_name,email,password_hash,role,is_active) VALUES (%s,%s,%s,%s,%s,TRUE)",
        (department_id, name, email, password_hash, role),
    )
    return cur.lastrowid, email, temporary_password


@admin_bp.route("/dashboard", methods=["GET", "POST"])
@admin_required
def dashboard():
    conn = get_db_connection()
    cur = conn.cursor(dictionary=True)
    try:
        if request.method == "POST":
            action = request.form.get("action", "")
            try:
                if action == "add_student":
                    course_id = request.form.get("course_id", type=int)
                    roll = _clean(request.form.get("roll_number"), 30)
                    year = request.form.get("admission_year", type=int)
                    semester = request.form.get("semester", type=int)
                    phone = _clean(request.form.get("phone"), 20) or None
                    dob = request.form.get("date_of_birth") or None
                    cur.execute("SELECT department_id FROM courses WHERE course_id=%s", (course_id,))
                    course = cur.fetchone()
                    if not course or not roll or not year or not 1 <= semester <= 12:
                        raise ValueError("Complete all required student and course details.")
                    user_id, email, temp = _new_account(cur, request.form.get("full_name"), request.form.get("email"), "student", course["department_id"])
                    cur.execute("INSERT INTO students (user_id,course_id,roll_number,admission_year,semester,phone,date_of_birth) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                                (user_id, course_id, roll, year, semester, phone, dob))
                    conn.commit()
                    flash(f"Student created. Login email: {email} | Temporary password: {temp} — copy it now and give it securely to the student.", "success")
                elif action == "add_faculty":
                    dept = request.form.get("department_id", type=int)
                    employee = _clean(request.form.get("employee_code"), 30)
                    designation = _clean(request.form.get("designation"), 80)
                    cur.execute("SELECT department_id FROM departments WHERE department_id=%s", (dept,))
                    if not cur.fetchone() or not employee or not designation:
                        raise ValueError("Complete the faculty department, employee code and designation.")
                    user_id, email, temp = _new_account(cur, request.form.get("full_name"), request.form.get("email"), "faculty", dept)
                    cur.execute("INSERT INTO faculty (user_id,department_id,employee_code,designation,phone,date_of_joining) VALUES (%s,%s,%s,%s,%s,%s)",
                                (user_id, dept, employee, designation, _clean(request.form.get("phone"),20) or None, request.form.get("date_of_joining") or None))
                    conn.commit()
                    flash(f"Faculty account created. Login email: {email} | Temporary password: {temp} — copy it now and give it securely to the faculty member.", "success")
                elif action == "update_student":
                    sid = request.form.get("student_id", type=int)
                    cur.execute("UPDATE users u JOIN students s ON s.user_id=u.user_id SET u.full_name=%s,u.email=%s,s.course_id=%s,s.roll_number=%s,s.admission_year=%s,s.semester=%s,s.phone=%s WHERE s.student_id=%s",
                                (_clean(request.form.get("full_name")), _clean(request.form.get("email"),150).lower(), request.form.get("course_id",type=int), _clean(request.form.get("roll_number"),30), request.form.get("admission_year",type=int), request.form.get("semester",type=int), _clean(request.form.get("phone"),20) or None, sid))
                    if cur.rowcount == 0:
                        raise ValueError("Student was not found or no details changed.")
                    conn.commit()
                    flash("Student details updated.", "success")
                elif action == "update_faculty":
                    fid = request.form.get("faculty_id", type=int)
                    cur.execute("UPDATE users u JOIN faculty f ON f.user_id=u.user_id SET u.full_name=%s,u.email=%s,f.department_id=%s,f.employee_code=%s,f.designation=%s,f.phone=%s WHERE f.faculty_id=%s",
                                (_clean(request.form.get("full_name")), _clean(request.form.get("email"),150).lower(), request.form.get("department_id",type=int), _clean(request.form.get("employee_code"),30), _clean(request.form.get("designation"),80), _clean(request.form.get("phone"),20) or None, fid))
                    if cur.rowcount == 0:
                        raise ValueError("Faculty member was not found or no details changed.")
                    conn.commit()
                    flash("Faculty details updated.", "success")
                elif action in ("deactivate_user", "activate_user"):
                    user_id = request.form.get("user_id", type=int)
                    cur.execute("UPDATE users SET is_active=%s WHERE user_id=%s AND role IN ('student','faculty')", (action == "activate_user", user_id))
                    conn.commit()
                    flash("Account status updated. Academic history has been preserved.", "success")
                elif action == "add_department":
                    cur.execute("INSERT INTO departments (department_name,department_code) VALUES (%s,%s)",
                                (_clean(request.form.get("department_name")), _clean(request.form.get("department_code"),20).upper()))
                    conn.commit()
                    flash("Department added.", "success")
                elif action == "add_course":
                    cur.execute("INSERT INTO courses (department_id,course_name,course_code,duration_years) VALUES (%s,%s,%s,%s)",
                                (request.form.get("department_id",type=int), _clean(request.form.get("course_name")), _clean(request.form.get("course_code"),20).upper(), request.form.get("duration_years",type=int)))
                    conn.commit()
                    flash("Course added.", "success")
                elif action == "assign_subject":
                    faculty_id = request.form.get("faculty_id", type=int)
                    subject_id = request.form.get("subject_id", type=int)
                    year = _clean(request.form.get("academic_year"),9)
                    if not faculty_id or not subject_id or len(year) != 9 or year[4] != "-":
                        raise ValueError("Choose faculty, subject and academic year in YYYY-YYYY format.")
                    cur.execute("""INSERT INTO faculty_subjects (faculty_id,subject_id,academic_year)
                                   VALUES (%s,%s,%s) ON DUPLICATE KEY UPDATE academic_year=VALUES(academic_year)""",
                                (faculty_id, subject_id, year))
                    conn.commit()
                    flash("Faculty subject assignment saved.", "success")
                elif action == "publish_announcement":
                    title = _clean(request.form.get("title"),150)
                    message = (request.form.get("message") or "").strip()
                    audience = request.form.get("audience","all")
                    if not title or not message or audience not in ("all","students","faculty"):
                        raise ValueError("Enter a title, message and valid audience.")
                    cur.execute("INSERT INTO announcements (user_id,title,message,audience) VALUES (%s,%s,%s,%s)",
                                (current_user.id,title,message,audience))
                    conn.commit()
                    flash("Announcement published.", "success")
                else:
                    abort(400)
            except ValueError as exc:
                conn.rollback()
                flash(str(exc), "error")
            except Error as exc:
                conn.rollback()
                current_app.logger.exception("Admin action failed")
                flash("Could not save the change. Check for duplicate email, roll number, employee code or department/course code.", "error")
            return redirect(url_for("admin.dashboard") + "#" + ("students" if action in ("add_student","update_student") else "faculty" if action in ("add_faculty","update_faculty") else "academics"))

        data = {"stats": {}, "departments": [], "courses": [], "subjects": [], "faculty": [],
                "students": [], "assignments": [], "announcements": [], "tables": [], "table_stats": [], "views": []}
        queries = {
            "departments": "SELECT department_id,department_name,department_code FROM departments ORDER BY department_name",
            "courses": "SELECT c.course_id,c.course_name,c.course_code,c.duration_years,c.department_id,d.department_name FROM courses c JOIN departments d ON d.department_id=c.department_id ORDER BY c.course_name",
            "subjects": "SELECT sub.subject_id,sub.subject_name,sub.subject_code,sub.semester,c.course_code FROM subjects sub JOIN courses c ON c.course_id=sub.course_id ORDER BY c.course_code,sub.semester,sub.subject_name",
            "faculty": "SELECT f.faculty_id,f.user_id,f.employee_code,f.designation,f.phone,f.department_id,u.full_name,u.email,u.is_active,d.department_name FROM faculty f JOIN users u ON u.user_id=f.user_id JOIN departments d ON d.department_id=f.department_id ORDER BY u.full_name",
            "students": "SELECT s.student_id,s.user_id,s.roll_number,s.admission_year,s.semester,s.phone,s.course_id,u.full_name,u.email,u.is_active,c.course_name,c.course_code,d.department_name FROM students s JOIN users u ON u.user_id=s.user_id JOIN courses c ON c.course_id=s.course_id JOIN departments d ON d.department_id=c.department_id ORDER BY u.full_name",
            "assignments": "SELECT fs.faculty_subject_id,fs.academic_year,u.full_name,f.employee_code,sub.subject_name,sub.subject_code FROM faculty_subjects fs JOIN faculty f ON f.faculty_id=fs.faculty_id JOIN users u ON u.user_id=f.user_id JOIN subjects sub ON sub.subject_id=fs.subject_id ORDER BY fs.academic_year DESC,u.full_name",
            "announcements": "SELECT title,message,audience,published_at FROM announcements ORDER BY published_at DESC LIMIT 8",
        }
        for key, query in queries.items():
            cur.execute(query)
            data[key] = cur.fetchall()
        counts = {
            "students":"SELECT COUNT(*) n FROM students",
            "faculty":"SELECT COUNT(*) n FROM faculty",
            "courses":"SELECT COUNT(*) n FROM courses",
            "subjects":"SELECT COUNT(*) n FROM subjects",
            "departments":"SELECT COUNT(*) n FROM departments",
            "sessions":"SELECT COUNT(*) n FROM attendance_sessions",
            "attendance_records":"SELECT COUNT(*) n FROM attendance_records",
            "exam_results":"SELECT COUNT(*) n FROM exam_results",
            "announcements":"SELECT COUNT(*) n FROM announcements",
            "users":"SELECT COUNT(*) n FROM users",
        }
        for key, query in counts.items():
            cur.execute(query)
            data["stats"][key] = cur.fetchone()["n"]
        cur.execute("""SELECT table_name FROM information_schema.tables
                       WHERE table_schema=DATABASE() AND table_type='BASE TABLE'
                       ORDER BY table_name""")
        data["tables"] = [row["table_name"] for row in cur.fetchall()]
        for table_name in data["tables"]:
            safe_name = table_name.replace(chr(96), chr(96) * 2)
            cur.execute("SELECT COUNT(*) AS total FROM " + chr(96) + safe_name + chr(96))
            data["table_stats"].append({"name": table_name, "total": cur.fetchone()["total"]})
        cur.execute("SELECT table_name FROM information_schema.views WHERE table_schema=DATABASE() ORDER BY table_name")
        data["views"] = [row["table_name"] for row in cur.fetchall()]
        cur.execute("SELECT DATABASE() AS database_name")
        data["database_name"] = cur.fetchone()["database_name"]
        conn.commit()
        return render_template("admin/dashboard.html", data=data)
    except Error:
        conn.rollback()
        current_app.logger.exception("Admin dashboard database operation failed")
        flash("Campus management data could not be loaded. Check the database connection and schema.", "error")
        return render_template("admin/dashboard.html", data={"stats":{},"departments":[],"courses":[],"subjects":[],"faculty":[],"students":[],"assignments":[],"announcements":[],"tables":[],"database_name":"smart_campus"})
    finally:
        cur.close()
