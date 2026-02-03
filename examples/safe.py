"""Example file with safe SQL patterns for testing sqlsafe."""
import sqlite3


def get_user_safe(db, user_id):
    """Proper parameterized queries."""
    conn = sqlite3.connect(db)
    cursor = conn.cursor()

    # Parameterized query (safe)
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))

    # Named parameters (safe)
    cursor.execute("SELECT * FROM users WHERE name = :name", {"name": user_id})

    # Multiple parameters (safe)
    cursor.execute(
        "SELECT * FROM users WHERE id = ? AND active = ?",
        (user_id, True)
    )

    # Static SQL (safe)
    cursor.execute("SELECT COUNT(*) FROM users")

    # executemany with parameters (safe)
    cursor.executemany(
        "INSERT INTO users (name, email) VALUES (?, ?)",
        [("Alice", "alice@example.com"), ("Bob", "bob@example.com")]
    )

    conn.close()


# Django ORM safe examples
def django_safe(request):
    """Django ORM safe patterns."""
    user_input = request.GET.get("q")

    from django.contrib.auth.models import User

    # ORM filter (safe - Django handles escaping)
    User.objects.filter(username=user_input)

    # .raw() with params argument (safe)
    User.objects.raw("SELECT * FROM auth_user WHERE username = %s", [user_input])


# SQLAlchemy safe examples
def sqlalchemy_safe(session, user_input):
    """SQLAlchemy safe patterns."""
    from sqlalchemy import text

    # text() with bindparams (safe)
    session.execute(
        text("SELECT * FROM users WHERE name = :name").bindparams(name=user_input)
    )

    # text() with static SQL (safe)
    session.execute(text("SELECT COUNT(*) FROM users"))
