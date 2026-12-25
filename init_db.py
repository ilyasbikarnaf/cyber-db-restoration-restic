import random
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

DB_PATH = Path("app_data/school.db")


def init_database():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    if DB_PATH.exists():
        DB_PATH.unlink()

    conn = sqlite3.connect(DB_PATH)
    # Requis par le Projet 15 : SQLite avec journalisation WAL
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")

    conn.executescript("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL
        );

        CREATE TABLE students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            major TEXT NOT NULL
        );

        CREATE TABLE grades (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            course TEXT NOT NULL,
            grade REAL CHECK(grade >= 0.0 AND grade <= 20.0) NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (student_id) REFERENCES students(id)
        );
    """)

    # Compte professeur de démonstration
    conn.execute(
        "INSERT INTO users (username, password, full_name, role) VALUES (?, ?, ?, ?)",
        ("admin", "admin123", "Administrateur", "Administrateur du département"),
    )

    students = [
        ("ETU-001", "Amina Bennani", "Cybersécurité"),
        ("ETU-002", "Youssef El Idrissi", "Informatique"),
        ("ETU-003", "Salma Tazi", "Réseaux & Systèmes"),
        ("ETU-004", "Omar Chraibi", "Cybersécurité"),
        ("ETU-005", "Khadija Alami", "Science des données"),
        ("ETU-006", "Mehdi Fassi", "Cybersécurité"),
        ("ETU-007", "Nadia Berrada", "Informatique"),
        ("ETU-008", "Karim Mansouri", "Réseaux & Systèmes"),
        ("ETU-009", "Lina Ziani", "Science des données"),
        ("ETU-010", "Tariq Haddad", "Cybersécurité"),
        ("ETU-011", "Hajar Alaoui", "Informatique"),
        ("ETU-012", "Amine Benjelloun", "Cybersécurité"),
    ]
    conn.executemany("INSERT INTO students (code, full_name, major) VALUES (?, ?, ?)", students)

    courses = ["Cybersécurité"]
    base_time = datetime.now() - timedelta(hours=3)
    grades_data = []
    for i in range(1, 41):
        sid = random.randint(1, len(students))
        course = random.choice(courses)
        grade = round(random.uniform(10.0, 19.5), 2)
        ts = (base_time + timedelta(minutes=i * 3)).strftime("%Y-%m-%d %H:%M:%S")
        grades_data.append((sid, course, grade, ts))

    conn.executemany(
        "INSERT INTO grades (student_id, course, grade, created_at) VALUES (?, ?, ?, ?)",
        grades_data,
    )
    conn.commit()
    mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    conn.close()
    print(f"Base de données prête (journal_mode={mode}, 12 étudiants, 40 notes)")


if __name__ == "__main__":
    init_database()
