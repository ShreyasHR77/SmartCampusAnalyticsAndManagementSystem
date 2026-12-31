"""Create or reset the first administrator account securely.

Run from the project root with the virtual environment active:
    python scripts/create_admin.py
"""
from getpass import getpass
from email_validator import EmailNotValidError, validate_email
import mysql.connector
from app import create_app
from app.auth import bcrypt

app = create_app()

def main():
    print("\nSMART CAMPUS - INITIAL ADMIN SETUP\n")
    name = input("Administrator full name: ").strip()
    raw_email = input("Administrator email: ").strip()
    try:
        email = validate_email(raw_email, check_deliverability=False).normalized
    except EmailNotValidError:
        print("Please enter a valid email address.")
        return
    password = getpass("Create a password (minimum 12 characters): ")
    confirm = getpass("Confirm password: ")
    if len(name) < 2 or len(name) > 100 or len(password) < 12 or password != confirm:
        print("Name or password is invalid, or the passwords do not match.")
        return

    with app.app_context():
        connection = mysql.connector.connect(
            host=app.config["DB_HOST"], port=app.config["DB_PORT"],
            database=app.config["DB_NAME"], user=app.config["DB_USER"],
            password=app.config["DB_PASSWORD"], autocommit=False,
        )
        cursor = connection.cursor()
        try:
            password_hash = bcrypt.generate_password_hash(password).decode("utf-8")
            cursor.execute("SELECT user_id, role FROM users WHERE email=%s LIMIT 1", (email,))
            existing = cursor.fetchone()
            if existing:
                if existing[1] != "admin":
                    connection.rollback()
                    print("That email belongs to a non-admin account. Use a separate email.")
                    return
                cursor.execute(
                    "UPDATE users SET full_name=%s,password_hash=%s,is_active=1 WHERE user_id=%s",
                    (name, password_hash, existing[0]),
                )
            else:
                cursor.execute(
                    "INSERT INTO users (full_name,email,password_hash,role,is_active) VALUES (%s,%s,%s,'admin',1)",
                    (name, email, password_hash),
                )
            connection.commit()
            print("\nAdministrator account is ready. Sign in using the Admin portal.")
        except mysql.connector.Error:
            connection.rollback()
            raise
        finally:
            cursor.close()
            connection.close()

if __name__ == "__main__":
    main()
