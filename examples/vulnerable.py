"""Example file with SQL injection vulnerabilities for testing sqlsafe."""
import sqlite3
import subprocess
import os


def get_user_bad(db, user_id):
    """Multiple SQL injection patterns."""
    conn = sqlite3.connect(db)
    cursor = conn.cursor()

    # SQL001: f-string in execute
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")

    # SQL002: .format() in execute
    cursor.execute("SELECT * FROM users WHERE name = '{}'".format(user_id))

    # SQL003: % formatting in execute
    cursor.execute("SELECT * FROM users WHERE email = '%s'" % user_id)

    # SQL004: String concatenation in execute
    cursor.execute("SELECT * FROM users WHERE id = " + str(user_id))

    # SQL005: Formatted SQL in variable
    query = f"SELECT * FROM orders WHERE user_id = {user_id}"
    cursor.execute(query)

    # SQL009: Dynamic table name
    cursor.execute(f"SELECT * FROM {user_id} WHERE active = 1")

    # SQL010: LIKE injection
    cursor.execute(f"SELECT * FROM users WHERE name LIKE '%{user_id}%'")

    # SQL011: Dynamic ORDER BY
    cursor.execute(f"SELECT * FROM users ORDER BY {user_id}")

    # SQL013: Multiple statements
    cursor.execute(f"SELECT 1; DROP TABLE users; SELECT * FROM users WHERE id = {user_id}")

    conn.close()


# Django ORM examples
def django_bad(request):
    """Django-specific injection patterns."""
    user_input = request.GET.get("q")

    # SQL006: Django .raw() with formatting
    from django.contrib.auth.models import User
    User.objects.raw(f"SELECT * FROM auth_user WHERE username = '{user_input}'")

    # SQL007: Django .extra() usage
    User.objects.extra(where=[f"username = '{user_input}'"])


# SQLAlchemy examples
def sqlalchemy_bad(session, user_input):
    """SQLAlchemy-specific injection patterns."""
    from sqlalchemy import text

    # SQL008: text() with formatting
    session.execute(text(f"SELECT * FROM users WHERE name = '{user_input}'"))

    # SQL008: text() with .format()
    session.execute(text("SELECT * FROM users WHERE id = {}".format(user_input)))


# Subprocess SQL client
def subprocess_bad(user_input):
    """SQL client via subprocess."""
    # SQL015: subprocess with SQL client
    subprocess.run(["mysql", "-e", f"SELECT * FROM users WHERE id = {user_input}"])

    # SQL015: os.system with SQL client
    os.system(f"psql -c 'SELECT * FROM users WHERE id = {user_input}'")
