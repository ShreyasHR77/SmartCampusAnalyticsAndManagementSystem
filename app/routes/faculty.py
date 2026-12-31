"""Faculty workspace and faculty-only academic management actions."""

from datetime import date, datetime
from functools import wraps
import math

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from mysql.connector import Error

from app.db import get_db_connection

faculty_bp = Blueprint("faculty", __name__, url_prefix="/faculty")


def faculty_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if current_user.role != "faculty":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def _faculty_id(cursor):
    cursor.execute("SELECT faculty_id FROM faculty WHERE user_id=%s LIMIT 1", (current_user.id,))
    row = cursor.fetchone()
    return row["faculty_id"] if row else None


def _assigned_subject(cursor, faculty_id, subject_id):
    cursor.execute(
        """SELECT sub.subject_id, sub.subject_name, sub.subject_code, sub.semester,
                  sub.course_id, c.course_name, c.course_code
           FROM faculty_subjects fs
           JOIN subjects sub ON sub.subject_id=fs.subject_id
           JOIN courses c ON c.course_id=sub.course_id
           WHERE fs.faculty_id=%s AND sub.subject_id=%s
           LIMIT 1""",
        (faculty_id, subject_id),
    )
    return cursor.fetchone()


@faculty_bp.get("/dashboard")
@faculty_required
def dashboard():
    conn = get_db_connection()
    cur = conn.cursor(dictionary=True)
    data = {"profile": None, "subjects": [], "sessions_count": 0, "students_count": 0,
            "today": date.today(), "recent_sessions": [], "notifications": [], "announcements": []}
    try:
        cur.execute(
            """SELECT f.faculty_id, f.employee_code, f.designation, d.department_name
               FROM faculty f JOIN departments d ON d.department_id=f.department_id
               WHERE f.user_id=%s LIMIT 1""",
            (current_user.id,),
        )
        data["profile"] = cur.fetchone()
        if not data["profile"]:
            abort(403)
        fid = data["profile"]["faculty_id"]
        cur.execute(
            """SELECT sub.subject_id, sub.subject_name, sub.subject_code, sub.semester,
                      c.course_id, c.course_name, c.course_code,
                      (SELECT COUNT(*) FROM students s WHERE s.course_id=c.course_id
                         AND s.semester=sub.semester) AS student_count
               FROM faculty_subjects fs
               JOIN subjects sub ON sub.subject_id=fs.subject_id
               JOIN courses c ON c.course_id=sub.course_id
               WHERE fs.faculty_id=%s
               GROUP BY sub.subject_id, sub.subject_name, sub.subject_code, sub.semester,
                        c.course_id, c.course_name, c.course_code
               ORDER BY sub.semester, sub.subject_name""",
            (fid,),
        )
        subjects = cur.fetchall()
        for subject in subjects:
            cur.execute(
                """SELECT s.student_id, s.roll_number, u.full_name
                   FROM students s JOIN users u ON u.user_id=s.user_id
                   WHERE s.course_id=%s AND s.semester=%s
                   ORDER BY s.roll_number""",
                (subject["course_id"], subject["semester"]),
            )
            subject["students"] = cur.fetchall()
            cur.execute(
                """SELECT es.exam_subject_id, e.exam_name, e.exam_type, es.max_marks, es.pass_marks
                   FROM exam_subjects es JOIN examinations e ON e.exam_id=es.exam_id
                   WHERE es.subject_id=%s AND e.course_id=%s AND e.semester=%s
                   ORDER BY e.start_date DESC, e.exam_name""",
                (subject["subject_id"], subject["course_id"], subject["semester"]),
            )
            subject["exams"] = cur.fetchall()
            for exam in subject["exams"]:
                cur.execute(
                    "SELECT student_id, marks_obtained, grade FROM exam_results WHERE exam_subject_id=%s",
                    (exam["exam_subject_id"],),
                )
                exam["results"] = {row["student_id"]: row for row in cur.fetchall()}
        data["subjects"] = subjects
        data["students_count"] = sum(s["student_count"] for s in subjects)
        cur.execute("SELECT COUNT(*) AS total FROM attendance_sessions WHERE faculty_id=%s", (fid,))
        data["sessions_count"] = cur.fetchone()["total"]
        cur.execute(
            """SELECT ats.session_id, ats.session_date, ats.topic, sub.subject_name,
                      COUNT(ar.attendance_id) AS marked_count
               FROM attendance_sessions ats
               JOIN subjects sub ON sub.subject_id=ats.subject_id
               LEFT JOIN attendance_records ar ON ar.session_id=ats.session_id
               WHERE ats.faculty_id=%s
               GROUP BY ats.session_id, ats.session_date, ats.topic, sub.subject_name
               ORDER BY ats.session_date DESC, ats.session_id DESC LIMIT 6""",
            (fid,),
        )
        data["recent_sessions"] = cur.fetchall()
        cur.execute("SELECT title,message,is_read,created_at FROM notifications WHERE user_id=%s ORDER BY created_at DESC LIMIT 5", (current_user.id,))
        data["notifications"] = cur.fetchall()
        cur.execute(
            """SELECT title,message,published_at FROM announcements
               WHERE audience IN ('all','faculty') AND (expires_at IS NULL OR expires_at>=NOW())
               ORDER BY published_at DESC LIMIT 4"""
        )
        data["announcements"] = cur.fetchall()
        conn.commit()
    except Error:
        conn.rollback()
        current_app.logger.exception("Faculty dashboard could not load")
        flash("Faculty information could not be loaded. Please refresh.", "error")
    finally:
        cur.close()
    return render_template("faculty/dashboard.html", data=data)


@faculty_bp.post("/attendance")
@faculty_required
def save_attendance():
    conn = get_db_connection()
    cur = conn.cursor(dictionary=True)
    try:
        fid = _faculty_id(cur)
        subject_id = request.form.get("subject_id", type=int)
        subject = _assigned_subject(cur, fid, subject_id) if fid and subject_id else None
        if not subject:
            abort(403)
        session_date = request.form.get("session_date", "")
        try:
            parsed_date = datetime.strptime(session_date, "%Y-%m-%d").date()
        except ValueError:
            flash("Choose a valid class date.", "error")
            return redirect(url_for("faculty.dashboard"))
        topic = request.form.get("topic", "").strip()[:200] or None
        cur.execute(
            "INSERT INTO attendance_sessions (subject_id,faculty_id,session_date,topic) VALUES (%s,%s,%s,%s)",
            (subject_id, fid, parsed_date, topic),
        )
        session_id = cur.lastrowid
        cur.execute(
            """SELECT student_id FROM students WHERE course_id=%s AND semester=%s""",
            (subject["course_id"], subject["semester"]),
        )
        students = cur.fetchall()
        valid_statuses = {"present", "absent", "late", "excused"}
        rows = []
        for student in students:
            status = request.form.get(f"status_{student['student_id']}", "absent")
            if status not in valid_statuses:
                status = "absent"
            rows.append((session_id, student["student_id"], status))
        if rows:
            cur.executemany(
                "INSERT INTO attendance_records (session_id,student_id,status) VALUES (%s,%s,%s)",
                rows,
            )
        conn.commit()
        flash(f"Attendance saved for {len(rows)} students in {subject['subject_name']}.", "success")
    except Error:
        conn.rollback()
        current_app.logger.exception("Faculty attendance update failed")
        flash("Attendance could not be saved. Please try again.", "error")
    finally:
        cur.close()
    return redirect(url_for("faculty.dashboard"))


@faculty_bp.route("/attendance/<int:session_id>", methods=["GET", "POST"])
@faculty_required
def edit_attendance(session_id):
    conn = get_db_connection()
    cur = conn.cursor(dictionary=True)
    try:
        fid = _faculty_id(cur)
        cur.execute(
            """SELECT ats.session_id, ats.session_date, ats.topic, ats.subject_id,
                      sub.subject_name, sub.subject_code
               FROM attendance_sessions ats
               JOIN subjects sub ON sub.subject_id=ats.subject_id
               WHERE ats.session_id=%s AND ats.faculty_id=%s LIMIT 1""",
            (session_id, fid),
        )
        session_row = cur.fetchone()
        if not session_row:
            abort(404)
        if request.method == "POST":
            cur.execute(
                "SELECT attendance_id, student_id FROM attendance_records WHERE session_id=%s",
                (session_id,),
            )
            records = cur.fetchall()
            valid_statuses = {"present", "absent", "late", "excused"}
            for record in records:
                status = request.form.get(f"status_{record['student_id']}", "")
                if status not in valid_statuses:
                    continue
                cur.execute(
                    "UPDATE attendance_records SET status=%s, marked_at=CURRENT_TIMESTAMP WHERE attendance_id=%s AND session_id=%s",
                    (status, record["attendance_id"], session_id),
                )
            topic = request.form.get("topic", "").strip()[:200] or None
            cur.execute("UPDATE attendance_sessions SET topic=%s WHERE session_id=%s AND faculty_id=%s", (topic, session_id, fid))
            conn.commit()
            flash("Attendance changes saved.", "success")
            return redirect(url_for("faculty.dashboard"))
        cur.execute(
            """SELECT ar.student_id, ar.status, s.roll_number, u.full_name
               FROM attendance_records ar
               JOIN students s ON s.student_id=ar.student_id
               JOIN users u ON u.user_id=s.user_id
               WHERE ar.session_id=%s ORDER BY s.roll_number""",
            (session_id,),
        )
        students = cur.fetchall()
        conn.commit()
        return render_template("faculty/attendance_edit.html", session=session_row, students=students)
    except Error:
        conn.rollback()
        current_app.logger.exception("Faculty attendance edit failed")
        flash("Attendance could not be updated. Please try again.", "error")
        return redirect(url_for("faculty.dashboard"))
    finally:
        cur.close()


@faculty_bp.post("/marks")
@faculty_required
def save_marks():
    conn = get_db_connection()
    cur = conn.cursor(dictionary=True)
    try:
        fid = _faculty_id(cur)
        exam_subject_id = request.form.get("exam_subject_id", type=int)
        student_id = request.form.get("student_id", type=int)
        marks = request.form.get("marks", type=float)
        if not fid or not exam_subject_id or not student_id or marks is None:
            flash("Enter a valid student and mark value.", "error")
            return redirect(url_for("faculty.dashboard"))
        cur.execute(
            """SELECT sub.subject_id, sub.course_id, sub.semester, es.max_marks
               FROM exam_subjects es
               JOIN examinations e ON e.exam_id=es.exam_id
               JOIN subjects sub ON sub.subject_id=es.subject_id
               JOIN faculty_subjects fs ON fs.subject_id=sub.subject_id AND fs.faculty_id=%s
               WHERE es.exam_subject_id=%s AND e.course_id=sub.course_id
                 AND e.semester=sub.semester LIMIT 1""",
            (fid, exam_subject_id),
        )
        exam = cur.fetchone()
        if not exam:
            abort(403)
        cur.execute(
            """SELECT student_id FROM students
               WHERE student_id=%s AND course_id=%s AND semester=%s LIMIT 1""",
            (student_id, exam["course_id"], exam["semester"]),
        )
        if not cur.fetchone() or not math.isfinite(marks) or marks < 0 or marks > float(exam["max_marks"]):
            flash(f"Marks must be between 0 and {exam['max_marks']}.", "error")
            return redirect(url_for("faculty.dashboard"))
        percent = 100 * marks / float(exam["max_marks"])
        grade = "A+" if percent >= 90 else "A" if percent >= 80 else "B+" if percent >= 70 else "B" if percent >= 60 else "C" if percent >= 50 else "F"
        cur.execute(
            """INSERT INTO exam_results (exam_subject_id,student_id,marks_obtained,grade,published_at)
               VALUES (%s,%s,%s,%s,NOW())
               ON DUPLICATE KEY UPDATE marks_obtained=VALUES(marks_obtained),
                 grade=VALUES(grade), published_at=NOW()""",
            (exam_subject_id, student_id, marks, grade),
        )
        conn.commit()
        flash("Student marks saved successfully.", "success")
    except Error:
        conn.rollback()
        current_app.logger.exception("Faculty marks update failed")
        flash("Marks could not be saved. Please try again.", "error")
    finally:
        cur.close()
    return redirect(url_for("faculty.dashboard"))
