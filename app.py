"""Projet 15 — Laboratoire de récupération après rançongiciel (Flask + SQLite WAL + Restic).

Lancement : python app.py
Chrome s'ouvre UNE SEULE FOIS dans un onglet au démarrage du serveur. Définir NO_BROWSER=1 pour désactiver.
"""
import json
import os
import random
import re
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import threading
import time
import unicodedata
import webbrowser
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
os.chdir(BASE_DIR)

from cryptography.fernet import Fernet  # noqa: E402
from flask import Flask, Response, flash, redirect, render_template, request, session, url_for  # noqa: E402

from init_db import init_database  # noqa: E402
from ransomware_sim import encrypt_working_directory  # noqa: E402

app = Flask(__name__)
app.secret_key = "project15-school-demo-secret"

HOST, PORT = "127.0.0.1", 5001

# Répertoires internes isolés
APP_DATA_DIR = Path("app_data")
DB_PATH = APP_DATA_DIR / "school.db"
RESTIC_REPO = Path("restic_repo")
SECONDARY_REPO = Path("restic_repo_secondary")
RESTORE_DIR = Path("restore_isolated")
TEST_DIR = Path("restore_test_tmp")
EDGE_DIR = Path("restore_edge_test")
STATE_FILE = Path("recovery_state.json")
RESTIC_PASSWORD = "project15_password"
RECOVERY_PASSWORD = os.environ.get("RECOVERY_PASSWORD", "recovery123")
RANSOM_DEADLINE_S = 120
PROBLEM_CHANCE = 0.70

LEGACY_DIRS = [Path("restic_repo_corrupt_clone")]


# ==============================================================================
# État + journalisation
# ==============================================================================
def _default_state() -> dict:
    return {
        "scenario": "Portail universitaire de notes pendant les examens (SQLite WAL + Restic).",
        "target_rto_s": 30.0,
        "target_rpo_tx": 5,
        "retention_keep": 0,
        "last_backup_tx_id": None,
        "last_backup_snap": None,
        "pre_attack_tx_id": None,
        "restore_result": None,
        "backup_inspection": None,
        "snapshot_health": {},
        "secondary_corrupt_packs": [],
        "edge_cases": {"missing_snap": None, "corrupted_pack": None},
        "alert": None,
        "plan_popup": None,
        "plan_copies": [],
        "timed_logs": [],
        "demo_encryption_key": None,
        "ransom_payment": {"attempts": 0, "success": False, "revealed_key": None, "last_message": None},
        "data_destroyed": False,
        "attack_started_at": None,
        "incident": None,
    }


def load_state() -> dict:
    data = {}
    if STATE_FILE.exists():
        try:
            data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            data = {}
    for k, v in _default_state().items():
        data.setdefault(k, v)
    if not isinstance(data["edge_cases"], dict):
        data["edge_cases"] = {"missing_snap": None, "corrupted_pack": None}
    return data


def save_state(state: dict):
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(STATE_FILE)


def log_step(step: str, duration_s: float, status: str, details: str):
    state = load_state()
    state["timed_logs"].append(
        {
            "time": datetime.now().strftime("%H:%M:%S"),
            "step": step,
            "duration_s": round(duration_s, 3),
            "status": status,
            "details": details,
        }
    )
    save_state(state)


def sanitize_msg(text: str) -> str:
    """Supprime tout nom de fichier ou chemin interne des messages affichés."""
    if not text:
        return ""
    cleaned = re.sub(r"[A-Za-z0-9_./\\-]+\.(?:db|wal|shm|locked|txt|json|pack)", "[données]", text)
    cleaned = re.sub(r"(?:app_data|restore_isolated|restore_test_tmp|restore_edge_test|restic_repo_secondary|restic_repo)[/\\]?", "", cleaned)
    return cleaned


def last_line(text: str, default: str = "Erreur inconnue") -> str:
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    raw = " · ".join(lines[-2:]) if lines else default
    return sanitize_msg(raw)


# ==============================================================================
# Utilitaires Restic
# ==============================================================================
def restic_available() -> bool:
    return shutil.which("restic") is not None


def run_restic(args: list[str], repo: Path = RESTIC_REPO) -> tuple[bool, str, str, float]:
    env = os.environ.copy()
    env["RESTIC_REPOSITORY"] = str(repo)
    env["RESTIC_PASSWORD"] = RESTIC_PASSWORD
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            ["restic", "--no-cache"] + args,
            env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
    except FileNotFoundError:
        return False, "", "Exécutable restic introuvable dans le PATH. Installez restic puis redémarrez l'application.", 0.0
    return proc.returncode == 0, proc.stdout, proc.stderr, time.perf_counter() - t0


def repo_ready(repo: Path) -> bool:
    return (repo / "config").exists()


def get_repo_snapshots(repo: Path) -> list[dict]:
    if not repo_ready(repo):
        return []
    ok, out, _, _ = run_restic(["snapshots", "--json"], repo=repo)
    if ok and out.strip():
        try:
            return sorted(json.loads(out), key=lambda s: s.get("time", ""))
        except json.JSONDecodeError:
            return []
    return []


def resolve_selection(selection: str) -> tuple[Path, str]:
    if "::" in selection:
        kind, snap_id = selection.split("::", 1)
        return (SECONDARY_REPO if kind == "alt" else RESTIC_REPO), snap_id
    return RESTIC_REPO, selection


def list_all_snapshots() -> list[dict]:
    st = load_state()
    health = st["snapshot_health"]
    items = []
    for kind, repo in (("main", RESTIC_REPO), ("alt", SECONDARY_REPO)):
        for s in get_repo_snapshots(repo):
            sid = s.get("short_id") or s.get("id", "")[:8]
            if not sid:
                continue
            items.append(
                {
                    "selection": f"{kind}::{sid}",
                    "short_id": sid,
                    "time": s.get("time", "")[:19].replace("T", " "),
                    "is_copy": False,
                }
            )
    # Include Plan 1-2-3 copies so they can be restored / tested / deleted like any other snapshot
    for c in st.get("plan_copies", []):
        src_sel = c.get("source_selection") or f"main::{c.get('source_snap', '')}"
        cname = c.get("name", "copy")
        ctime = c.get("created_at", "")
        items.append(
            {
                "selection": src_sel,
                "short_id": cname,
                "time": ctime,
                "is_copy": True,
                "copy_name": cname,
            }
        )
    items.sort(key=lambda e: e["time"])
    for i, e in enumerate(items, 1):
        e["number"] = i
        e["label"] = f"Sauvegarde #{i} — {e['short_id']} ({e['time']})"
        e["health"] = health.get(e["selection"])
    return items


def remove_readonly_tree(target_dir: Path):
    if not target_dir.exists():
        return
    for p in [target_dir, *target_dir.rglob("*")]:
        try:
            os.chmod(p, p.stat().st_mode | stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
        except OSError:
            pass
    shutil.rmtree(target_dir, ignore_errors=True)


def pack_files(repo: Path) -> dict[str, int]:
    data = repo / "data"
    if not data.exists():
        return {}
    return {p.name: p.stat().st_size for p in data.rglob("*") if p.is_file()}


def corrupt_pack(repo: Path, pack_name: str) -> bool:
    for p in (repo / "data").rglob(pack_name):
        if p.is_file():
            os.chmod(p.parent, 0o755)
            os.chmod(p, 0o644)
            raw = bytearray(p.read_bytes())
            mid = len(raw) // 2
            for i in range(mid, min(mid + 32, len(raw))):
                raw[i] ^= 0xFF
            p.write_bytes(bytes(raw))
            return True
    return False


# ==============================================================================
# Utilitaires Base de Données
# ==============================================================================
def locked_files() -> list[Path]:
    return list(APP_DATA_DIR.glob("*.locked")) if APP_DATA_DIR.exists() else []


@contextmanager
def db():
    if not DB_PATH.exists():
        raise sqlite3.DatabaseError("Base de données introuvable ou chiffrée !")
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("SELECT name FROM sqlite_master LIMIT 1;").fetchone()
        yield conn
    finally:
        conn.close()


def read_db_preview(path: Path) -> dict:
    try:
        conn = sqlite3.connect(path)
        try:
            integrity = conn.execute("PRAGMA integrity_check;").fetchone()[0]
            fk_errors = len(conn.execute("PRAGMA foreign_key_check;").fetchall())
            users = conn.execute("SELECT COUNT(*) FROM users;").fetchone()[0]
            students = conn.execute("SELECT COUNT(*) FROM students;").fetchone()[0]
            grades, max_id = conn.execute("SELECT COUNT(*), MAX(id) FROM grades;").fetchone()
        finally:
            conn.close()
        return {
            "integrity": integrity, "fk_errors": fk_errors,
            "users_cnt": users, "students_cnt": students, "grades_cnt": grades,
            "max_grade_id": max_id,
        }
    except sqlite3.DatabaseError as e:
        return {"error": sanitize_msg(str(e))}


# ==============================================================================
# Test / restauration / sauvegarde d'instantanés
# ==============================================================================
def count_ls_entries(out: str) -> int:
    count = 0
    for line in (out or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if obj.get("type") in ("file", "dir"):
            raw = obj.get("path", obj.get("name", ""))
            if "app_data" in raw and re.sub(r"^.*app_data[/\\]?", "", raw):
                count += 1
    return count


def test_snapshot(selection: str, store_inspection: bool = True) -> dict:
    repo, snap_id = resolve_selection(selection)
    t0 = time.perf_counter()

    ls_ok, ls_out, _, _ = run_restic(["ls", "--json", snap_id], repo=repo)
    entry_count = count_ls_entries(ls_out) if ls_ok else 0

    remove_readonly_tree(TEST_DIR)
    TEST_DIR.mkdir(parents=True, exist_ok=True)
    ok, _, err, restore_dt = run_restic(["restore", snap_id, "--target", str(TEST_DIR), "--verify"], repo=repo)

    status, error_detail, db_preview = "HEALTHY", None, None
    if not ok:
        status, error_detail = "CORRUPTED", last_line(err)
    else:
        restored_db = next(TEST_DIR.rglob("school.db"), None)
        if not restored_db:
            status, error_detail = "CORRUPTED", "L'instantané ne contient pas la base de données"
        else:
            db_preview = read_db_preview(restored_db)
            if db_preview.get("error"):
                status, error_detail = "CORRUPTED", db_preview["error"]
            elif db_preview["integrity"] != "ok" or db_preview["fk_errors"]:
                status, error_detail = "CORRUPTED", f"PRAGMA integrity_check = {db_preview['integrity']}, erreurs FK = {db_preview['fk_errors']}"
    remove_readonly_tree(TEST_DIR)

    state = load_state()
    meta = next((e for e in list_all_snapshots() if e["selection"] == selection), None)
    record = {
        "selection": selection,
        "snapshot_id": snap_id,
        "resolved_id": snap_id,
        "snap_time": meta["time"] if meta else "N/A",
        "number": meta["number"] if meta else None,
        "is_corrupted": status == "CORRUPTED",
        "check_status": status,
        "check_duration_s": round(restore_dt, 3),
        "total_duration_s": round(time.perf_counter() - t0, 3),
        "tested_at": datetime.now().strftime("%H:%M:%S"),
        "error_detail": error_detail,
        "file_count": entry_count,
        "db_preview": db_preview,
    }
    state["snapshot_health"][selection] = record
    if store_inspection:
        state["backup_inspection"] = record
    save_state(state)
    fr_status = "SAIN" if status == "HEALTHY" else "CORROMPU"
    log_step(
        "Test d'instantané",
        record["total_duration_s"],
        "OK" if status == "HEALTHY" else "CORRUPTED",
        f"Instantané={snap_id} est {fr_status}" + (f" — {error_detail}" if error_detail else f" ({entry_count} éléments)"),
    )
    return record


def find_healthy_fallback(exclude: str | None = None, max_tests: int = 10) -> dict | None:
    tested = 0
    for e in reversed(list_all_snapshots()):
        if e["selection"] == exclude:
            continue
        h = e["health"]
        if h and h["check_status"] == "CORRUPTED":
            continue
        if not (h and h["check_status"] == "HEALTHY"):
            if tested >= max_tests:
                break
            h = test_snapshot(e["selection"], store_inspection=False)
            tested += 1
        if h["check_status"] == "HEALTHY":
            return e
    return None


def set_alert(selection: str, error_detail: str, action: str):
    fb = find_healthy_fallback(exclude=selection)
    sid = resolve_selection(selection)[1]
    state = load_state()
    state["alert"] = {
        "issue": f"La sauvegarde '{sid}' a échoué lors de {action}. Utiliser une sauvegarde endommagée risque d'échouer ou de corrompre silencieusement les enregistrements restaurés.",
        "error_detail": sanitize_msg(error_detail) or "La vérification d'intégrité a signalé une erreur de données.",
        "solution": (
            f"Utilisez l'instantané sain le plus récent ({fb['label']}). Il a réussi une restauration vérifiée complète + PRAGMA integrity_check."
            if fb else "Aucun instantané sain trouvé. Prenez un nouvel instantané lorsque la base de données est en ligne."
        ),
        "fallback_selection": fb["selection"] if fb else None,
        "fallback_label": fb["label"] if fb else None,
    }
    save_state(state)


def restore_snapshot_to_isolated(selection: str, step_label: str = "4. Restauration isolée") -> tuple[bool, str]:
    repo, snap_id = resolve_selection(selection)
    remove_readonly_tree(RESTORE_DIR)
    RESTORE_DIR.mkdir(parents=True, exist_ok=True)

    t0 = time.perf_counter()
    ok, _, err, restore_dt = run_restic(["restore", snap_id, "--target", str(RESTORE_DIR), "--verify"], repo=repo)
    state = load_state()
    if not ok:
        msg = last_line(err, f"Échec de la restauration de l'instantané '{snap_id}'")
        remove_readonly_tree(RESTORE_DIR)
        state["restore_result"] = None
        save_state(state)
        log_step(step_label, restore_dt, "ERROR", f"Instantané={snap_id} : {msg}")
        return False, msg

    restored_db = next(RESTORE_DIR.rglob("school.db"), None)
    if not restored_db:
        msg = "L'instantané restauré ne contient pas la base de données"
        log_step(step_label, restore_dt, "ERROR", msg)
        return False, msg

    pv = read_db_preview(restored_db)
    if pv.get("error"):
        log_step(step_label, restore_dt, "ERROR", pv["error"])
        return False, pv["error"]

    total_rto = time.perf_counter() - t0
    pre_tx = state.get("pre_attack_tx_id") or pv["max_grade_id"] or 0
    lost_tx = max(0, pre_tx - (pv["max_grade_id"] or 0))
    meta = next((e for e in list_all_snapshots() if e["selection"] == selection), None)
    state["restore_result"] = {
        "snapshot_id": snap_id,
        "label": meta["label"] if meta else snap_id,
        "total_rto_s": round(total_rto, 3),
        "integrity": pv["integrity"],
        "fk_errors": pv["fk_errors"],
        "restored_max_tx": pv["max_grade_id"],
        "total_grades": pv["grades_cnt"],
        "lost_tx": lost_tx,
        "rto_met": total_rto <= state["target_rto_s"],
        "rpo_met": lost_tx <= state["target_rpo_tx"],
    }
    save_state(state)
    log_step(step_label, total_rto, "OK", f"Instantané={snap_id}, PRAGMA={pv['integrity']}, FK={pv['fk_errors']}, Perdues={lost_tx} tx")
    return True, f"Instantané '{snap_id}' restauré en {total_rto:.3f}s — intégrité : {pv['integrity']}."


def take_snapshot(kind: str = "auto", keep: int = 0) -> tuple[bool, str, str | None]:
    if kind == "auto":
        kind = "problem" if random.random() < PROBLEM_CHANCE else "healthy"
    if not DB_PATH.exists():
        return False, "La base de données scolaire est hors ligne — impossible de créer un instantané.", None
    repo = RESTIC_REPO if kind == "healthy" else SECONDARY_REPO

    if not repo_ready(repo):
        ok, _, err, dt = run_restic(["init"], repo=repo)
        if not ok:
            return False, last_line(err, "Échec de l'initialisation Restic"), None
        log_step("2. Initialisation Restic", dt, "OK", "Dépôt de sauvegarde isolé initialisé")

    with db() as conn:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        last_tx = conn.execute("SELECT MAX(id) FROM grades;").fetchone()[0]

    before = pack_files(repo)
    ok, _, err, dt = run_restic(["backup", str(APP_DATA_DIR)], repo=repo)
    if not ok:
        log_step("2. Sauvegarde Restic", dt, "ERROR", last_line(err))
        return False, last_line(err, "Échec de la sauvegarde Restic"), None

    snaps = get_repo_snapshots(repo)
    snap_id = snaps[-1].get("short_id") or snaps[-1]["id"][:8] if snaps else "latest"
    selection = f"{'main' if kind == 'healthy' else 'alt'}::{snap_id}"

    state = load_state()
    state["last_backup_tx_id"] = last_tx
    state["last_backup_snap"] = snap_id
    state["pre_attack_tx_id"] = max(state.get("pre_attack_tx_id") or 0, last_tx or 0)
    state["alert"] = None

    if kind == "problem":
        after = pack_files(repo)
        new_packs = {n: s for n, s in after.items() if n not in before}
        done = state["secondary_corrupt_packs"]
        if new_packs:
            victim = max(new_packs, key=new_packs.get)
            if corrupt_pack(repo, victim):
                done.append(victim)
        elif not done and after:
            victim = max(after, key=after.get)
            if corrupt_pack(repo, victim):
                done.append(victim)

    save_state(state)
    if kind == "healthy" and keep > 0:
        f_ok, _, f_err, _ = run_restic(["forget", "--keep-last", str(keep), "--prune"], repo=repo)
        if not f_ok:
            log_step("2. Rétention", 0.0, "WARN", last_line(f_err))
    log_step("2. Sauvegarde Restic", dt, "OK", f"Instantané={snap_id}, dernière_tx={last_tx}")
    return True, f"Instantané {snap_id} créé (dernière transaction #{last_tx}). Testez-le pour vérifier son intégrité.", selection


# ==============================================================================
# État d'attaque (compte à rebours côté serveur)
# ==============================================================================
def db_state() -> str:
    if DB_PATH.exists():
        return "online"
    if locked_files():
        return "encrypted"
    return "destroyed" if load_state().get("data_destroyed") else "offline"


def attack_remaining() -> int | None:
    state = load_state()
    if state.get("data_destroyed") or not locked_files():
        return None
    started = state.get("attack_started_at")
    if not started:
        return RANSOM_DEADLINE_S
    return max(0, int(RANSOM_DEADLINE_S - (time.time() - started)))


def destroy_if_expired():
    rem = attack_remaining()
    if rem is not None and rem <= 0:
        for fpath in list(APP_DATA_DIR.glob("*")):
            if fpath.is_file():
                fpath.unlink()
        state = load_state()
        state["data_destroyed"] = True
        state["demo_encryption_key"] = None
        state["ransom_payment"] = {"attempts": 0, "success": False, "revealed_key": None, "last_message": None}
        save_state(state)
        log_step("Délai expiré", 0.0, "DATA DESTROYED", "Délai dépassé — données chiffrées effacées, déchiffrement et paiement impossibles.")


def render_down(error: str = "Base de données introuvable ou chiffrée !"):
    destroy_if_expired()
    st = load_state()
    rem = attack_remaining()
    return render_template(
        "down.html",
        db_error=sanitize_msg(error),
        demo_key=st.get("demo_encryption_key"),
        ransom=st.get("ransom_payment"),
        destroyed=st.get("data_destroyed"),
        remaining=rem if rem is not None else 0,
    ), 503


# ==============================================================================
# PARTIE 1 : LE SITE SCOLAIRE
# ==============================================================================
def norm_name(name: str) -> str:
    """Normalise un nom (casse, accents, espaces, ponctuation) pour détecter un étudiant existant."""
    stripped = "".join(c for c in unicodedata.normalize("NFKD", name) if not unicodedata.combining(c))
    cleaned = re.sub(r"[^a-z0-9\s]", " ", stripped.casefold())
    return " ".join(cleaned.split())


@app.route("/")
def index():
    return redirect(url_for("dashboard") if "user" in session else url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    try:
        with db() as conn:
            if request.method == "POST":
                username = request.form.get("username", "").strip()
                password = request.form.get("password", "").strip()
                user = conn.execute(
                    "SELECT * FROM users WHERE username = ? AND password = ?", (username, password)
                ).fetchone()
                if user:
                    session["user"] = user["full_name"]
                    return redirect(url_for("dashboard"))
                error = "Identifiants invalides."
    except sqlite3.DatabaseError as e:
        return render_down(str(e))
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard", methods=["GET", "POST"])
def dashboard():
    if "user" not in session:
        return redirect(url_for("login"))
    try:
        with db() as conn:
            if request.method == "POST":
                student_name = request.form.get("student_name", "").strip()
                course = request.form.get("course", "Cybersécurité")
                try:
                    grade = float(request.form.get("grade", "").replace(",", "."))
                except ValueError:
                    grade = None
                if not student_name or grade is None or not (0 <= grade <= 20):
                    flash("Veuillez saisir un nom d'étudiant et une note entre 0 et 20.", "error")
                    return redirect(url_for("dashboard"))

                student_name = " ".join(student_name.split())
                wanted = norm_name(student_name)
                if not wanted:
                    flash("Veuillez saisir un nom d'étudiant valide.", "error")
                    return redirect(url_for("dashboard"))

                all_students = conn.execute("SELECT * FROM students ORDER BY id").fetchall()
                student = next(
                    (r for r in all_students if norm_name(r["full_name"]) == wanted),
                    None,
                )
                if student:
                    flash(f"⚠️ L'étudiant « {student['full_name']} » ({student['code']}) existe déjà — ajout refusé.", "error")
                    return redirect(url_for("dashboard"))

                next_id = (conn.execute("SELECT MAX(id) FROM students").fetchone()[0] or 0) + 1
                conn.execute(
                    "INSERT INTO students (code, full_name, major) VALUES (?, ?, ?)",
                    (f"ETU-{next_id:03d}", student_name, "Non spécifiée"),
                )
                conn.commit()
                student = conn.execute("SELECT * FROM students WHERE id = last_insert_rowid()").fetchone()

                now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                conn.execute(
                    "INSERT INTO grades (student_id, course, grade, created_at) VALUES (?, ?, ?, ?)",
                    (student["id"], course, grade, now),
                )
                conn.commit()
                max_id = conn.execute("SELECT MAX(id) FROM grades;").fetchone()[0]
                state = load_state()
                state["pre_attack_tx_id"] = max_id
                save_state(state)
                flash(f"✅ Nouvel étudiant « {student['full_name']} » ({student['code']}) ajouté avec la note {grade}/20.", "success")
                return redirect(url_for("dashboard"))

            students_count = conn.execute("SELECT COUNT(*) FROM students;").fetchone()[0]
            grades = conn.execute(
                """SELECT g.id, s.code, s.full_name, g.course, g.grade, g.created_at
                   FROM grades g JOIN students s ON s.id = g.student_id
                   ORDER BY g.id DESC LIMIT 25;"""
            ).fetchall()
            stats = conn.execute(
                "SELECT COUNT(*) AS total, ROUND(AVG(grade), 2) AS avg_g, MAX(id) AS last_id FROM grades;"
            ).fetchone()
    except sqlite3.IntegrityError:
        flash("La base de données a rejeté cette note (doit être entre 0 et 20).", "error")
        return redirect(url_for("dashboard"))
    except sqlite3.DatabaseError as e:
        return render_down(str(e))

    st = load_state()
    last_bk = st.get("last_backup_tx_id")
    unprotected = (stats["last_id"] or 0) - (last_bk or 0) if last_bk is not None else None
    return render_template(
        "dashboard.html", user=session["user"], students_count=students_count, grades=grades, stats=stats,
        last_backup_tx=last_bk, unprotected=unprotected,
    )


# ==============================================================================
# PARTIE 2 : CONSOLE DE RÉCUPÉRATION ET D'INCIDENT
# ==============================================================================

@app.before_request
def require_login_for_recovery():
    if request.path in ("/recovery/login", "/recovery/logout"):
        return
    if request.path == "/recovery" or request.path.startswith("/recovery/"):
        if not session.get("recovery_auth"):
            return redirect(url_for("recovery_login"))


def back_to_snapshots():
    return redirect(url_for("recovery") + "#snapshots")


def build_objectives(state: dict) -> dict:
    rto_t, rpo_t = state["target_rto_s"], state["target_rpo_tx"]
    tiles, notes = [], []

    last_bk, cur = state.get("last_backup_tx_id"), state.get("pre_attack_tx_id")
    if last_bk is None or cur is None:
        tiles.append({"k": "Données à risque", "v": "—", "sub": "aucun instantané", "cls": "bad"})
        notes.append({"text": "Aucun instantané n'existe encore : une attaque maintenant perdrait toutes les données. Prenez un instantané.", "cls": "bad"})
    else:
        exp = max(0, cur - last_bk)
        ok = exp <= rpo_t
        tiles.append({"k": "Données à risque", "v": f"{exp} tx", "sub": f"objectif ≤ {rpo_t} · depuis le dernier instantané", "cls": "ok" if ok else "bad"})
        if not ok:
            notes.append({"text": f"Risque RPO : {exp} transaction(s) ne sont dans aucun instantané (objectif ≤ {rpo_t}). Prenez un instantané maintenant.", "cls": "bad"})

    rr = state.get("restore_result")
    if rr:
        rto_ok, rpo_ok = rr["total_rto_s"] <= rto_t, rr["lost_tx"] <= rpo_t
        tiles.append({"k": "Dernière restauration (RTO)", "v": f"{rr['total_rto_s']:g}s", "sub": f"objectif ≤ {rto_t:g}s", "cls": "ok" if rto_ok else "bad"})
        tiles.append({"k": "Perte de données (RPO)", "v": f"{rr['lost_tx']} tx", "sub": f"objectif ≤ {rpo_t}", "cls": "ok" if rpo_ok else "bad"})
        if not rto_ok:
            notes.append({"text": f"RTO dépassé : la restauration a pris {rr['total_rto_s']:g}s (objectif ≤ {rto_t:g}s).", "cls": "bad"})
        if not rpo_ok:
            notes.append({"text": f"RPO dépassé : {rr['lost_tx']} transaction(s) perdue(s) (objectif ≤ {rpo_t}). Sauvegardez plus souvent.", "cls": "bad"})
    else:
        tiles.append({"k": "Dernière restauration (RTO)", "v": "—", "sub": f"objectif ≤ {rto_t:g}s", "cls": ""})
        tiles.append({"k": "Perte de données (RPO)", "v": "—", "sub": f"objectif ≤ {rpo_t}", "cls": ""})

    inc = state.get("incident")
    if inc and inc.get("downtime_s") is not None:
        ok = inc["downtime_s"] <= rto_t
        tiles.append({"k": "Indisponibilité réelle (attaque → en ligne)", "v": f"{inc['downtime_s']:g}s", "sub": f"objectif ≤ {rto_t:g}s", "cls": "ok" if ok else "bad"})
        if not ok:
            notes.append({"text": f"Le site a été hors ligne {inc['downtime_s']:g}s au total — le temps de réaction compte aussi dans le RTO.", "cls": "bad"})
    else:
        tiles.append({"k": "Indisponibilité réelle (attaque → en ligne)", "v": "—", "sub": "mesurée après remise en ligne", "cls": ""})

    if rr and not notes:
        notes.append({"text": "Les deux objectifs RTO et RPO sont atteints. 🎉", "cls": "ok"})
    meter = None
    if rr:
        meter = {"pct": min(100, round(rr["total_rto_s"] / rto_t * 100)), "ok": rr["total_rto_s"] <= rto_t}
    return {"tiles": tiles, "notes": notes, "meter": meter}


@app.route("/recovery")
def recovery():
    destroy_if_expired()
    state = load_state()
    snapshots = list(reversed(list_all_snapshots()))
    return render_template(
        "recovery.html",
        state=state,
        snapshots=snapshots,
        obj=build_objectives(state),
        db_state=db_state(),
        attack_remaining=attack_remaining(),
        restic_ok=restic_available(),
        has_restore=RESTORE_DIR.exists() and next(RESTORE_DIR.rglob("school.db"), None) is not None,
    )


@app.route("/recovery/targets", methods=["POST"])
def set_targets():
    try:
        rto = float(request.form["target_rto_s"].strip().replace(",", "."))
        rpo = int(float(request.form["target_rpo_tx"].strip().replace(",", ".")))
    except (KeyError, ValueError):
        flash("Les valeurs RTO et RPO doivent être des nombres.", "error")
        return redirect(url_for("recovery") + "#objectives")
    if not (0 < rto <= 86400) or not (0 <= rpo <= 100000):
        flash("Le RTO doit être supérieur à 0 seconde et le RPO supérieur ou égal à 0 transaction.", "error")
        return redirect(url_for("recovery") + "#objectives")
    state = load_state()
    state["target_rto_s"], state["target_rpo_tx"] = rto, rpo
    save_state(state)
    log_step("1. Objectifs RTO/RPO", 0.0, "OK", f"RTO={rto:g}s, RPO<={rpo} tx")
    flash(f"🎯 Objectifs enregistrés : RTO ≤ {rto:g}s, RPO ≤ {rpo} transaction(s) perdue(s).", "success")
    return redirect(url_for("recovery") + "#objectives")


@app.route("/recovery/backup", methods=["POST"])
def do_backup():
    if not restic_available():
        flash("restic n'est pas installé ou introuvable dans le PATH.", "error")
        return redirect(url_for("recovery"))
    try:
        keep = max(0, int(request.form.get("retention_keep", 0)))
    except ValueError:
        keep = 0
    state = load_state()
    state["retention_keep"] = keep
    save_state(state)
    ok, msg, _ = take_snapshot("auto", keep=keep)
    flash(("💾 " if ok else "⚠️ ") + msg, "success" if ok else "error")
    return back_to_snapshots()


@app.route("/recovery/inspect", methods=["POST"])
def inspect_backup():
    if not restic_available():
        flash("restic n'est pas installé ou introuvable dans le PATH.", "error")
        return redirect(url_for("recovery"))
    selection = request.form.get("snapshot_selection", "")
    if not selection:
        flash("Choisissez un instantané à tester.", "error")
        return back_to_snapshots()
    rec = test_snapshot(selection)
    if rec["is_corrupted"]:
        set_alert(selection, rec["error_detail"], "du test d'intégrité")
        flash(f"❌ L'instantané {rec['snapshot_id']} est CORROMPU.", "error")
    else:
        flash(f"✅ L'instantané {rec['snapshot_id']} est SAIN ({rec['file_count']} éléments, {rec['total_duration_s']}s).", "success")
    return back_to_snapshots()


@app.route("/recovery/test_all", methods=["POST"])
def test_all():
    if not restic_available():
        flash("restic n'est pas installé ou introuvable dans le PATH.", "error")
        return redirect(url_for("recovery"))
    entries = list_all_snapshots()
    if not entries:
        flash("Aucun instantané à tester pour le moment.", "error")
        return back_to_snapshots()
    bad = []
    for e in entries:
        rec = test_snapshot(e["selection"])
        if rec["is_corrupted"]:
            bad.append((e, rec))
    good_entries = []
    for e in entries:
        h = load_state()["snapshot_health"].get(e["selection"])
        if h and h.get("check_status") == "HEALTHY":
            good_entries.append(e)
    st = load_state()
    if good_entries:
        def _data_score(entry):
            h = st["snapshot_health"].get(entry["selection"]) or {}
            pv = h.get("db_preview") or {}
            grades = pv.get("grades_cnt") or 0
            files = h.get("file_count") or 0
            return (grades, files, entry.get("time", ""))

        good_entries.sort(key=_data_score, reverse=True)
        best_healthy = good_entries[0]
        best_h = st["snapshot_health"].get(best_healthy["selection"]) or {}
        best_pv = best_h.get("db_preview") or {}
        st["plan_popup"] = {
            "selection": best_healthy["selection"],
            "snap_name": best_healthy["short_id"],
            "time": best_healthy["time"],
            "grades_cnt": best_pv.get("grades_cnt", 0),
            "file_count": best_h.get("file_count", 0),
            "healthy_count": len(good_entries),
        }
    else:
        st["plan_popup"] = None
    save_state(st)

    good = len(entries) - len(bad)
    if bad:
        e, rec = bad[-1]
        set_alert(e["selection"], rec["error_detail"], "du test d'intégrité")
        flash(f"{len(entries)} instantané(s) testé(s) : {good} sain(s), {len(bad)} corrompu(s).", "error")
    else:
        flash(f"{len(entries)} instantané(s) testé(s) : tous sains ✅", "success")
    return back_to_snapshots()


@app.route("/recovery/attack", methods=["POST"])
def do_attack():
    if not DB_PATH.exists():
        flash("La base de données est déjà hors ligne.", "error")
        return redirect(url_for("recovery"))
    with db() as conn:
        last_tx = conn.execute("SELECT MAX(id) FROM grades;").fetchone()[0]
    state = load_state()
    state["pre_attack_tx_id"] = last_tx
    save_state(state)

    t0 = time.perf_counter()
    count, demo_key = encrypt_working_directory(expose_key_for_demo=True)
    dt = time.perf_counter() - t0
    state = load_state()
    state["demo_encryption_key"] = demo_key
    state["ransom_payment"] = {"attempts": 0, "success": False, "revealed_key": None, "last_message": None}
    state["data_destroyed"] = False
    state["attack_started_at"] = time.time()
    state["restore_result"] = None
    state["incident"] = None
    save_state(state)
    log_step("3. Attaque Rançongiciel", dt, "ATTACK", f"{count} élément(s) chiffré(s) avec Fernet AES")
    return redirect(url_for("recovery"))


@app.route("/recovery/restore", methods=["POST"])
def do_restore():
    selection = request.form.get("snapshot_selection", "")
    if not selection:
        flash("Aucun instantané disponible à restaurer.", "error")
        return redirect(url_for("recovery"))
    ok, msg = restore_snapshot_to_isolated(selection, "4. Restauration isolée + vérification d'intégrité")
    if ok:
        flash("✅ " + msg + " Vérifiez les résultats puis remettez le portail en ligne.", "success")
        return redirect(url_for("recovery") + "#results")
    set_alert(selection, msg, "de la restauration isolée")
    flash(f"❌ Échec de la restauration : {msg}", "error")
    return back_to_snapshots()


@app.route("/recovery/promote", methods=["POST"])
def promote_restored():
    state = load_state()
    rr = state.get("restore_result")
    restored_db = next(RESTORE_DIR.rglob("school.db"), None) if RESTORE_DIR.exists() else None
    if not restored_db or not rr or rr.get("integrity") != "ok" or rr.get("fk_errors"):
        flash("Restaurez d'abord un instantané et validez la vérification d'intégrité.", "error")
        return redirect(url_for("recovery"))
    started = state.get("attack_started_at")
    incident_s = round(time.time() - started, 1) if started else None
    remove_readonly_tree(APP_DATA_DIR)
    APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copy2(restored_db, DB_PATH)
    state = load_state()
    state["pre_attack_tx_id"] = rr.get("restored_max_tx") or 0
    state["incident"] = {"downtime_s": incident_s, "lost_tx": rr.get("lost_tx", 0)} if incident_s is not None else None
    state.update(
        alert=None, data_destroyed=False, attack_started_at=None, demo_encryption_key=None,
        ransom_payment={"attempts": 0, "success": False, "revealed_key": None, "last_message": None},
    )
    save_state(state)
    log_step("4b. Service restauré", 0.01, "OK", "Base de données vérifiée mise en production — portail scolaire en ligne")
    flash("🟢 Le site scolaire est de nouveau en ligne.", "success")
    return redirect(url_for("recovery"))


@app.route("/recovery/edge_missing", methods=["POST"])
def edge_missing():
    remove_readonly_tree(EDGE_DIR)
    ok, _, err, dt = run_restic(["restore", "deadbeef", "--target", str(EDGE_DIR)], repo=RESTIC_REPO)
    remove_readonly_tree(EDGE_DIR)
    fb = find_healthy_fallback()
    fallback = fb["label"] if fb else "aucun pour l'instant"
    msg = f"La restauration de « deadbeef » a échoué comme prévu ({last_line(err)}) → solution de repli : {fallback}"
    state = load_state()
    state["edge_cases"]["missing_snap"] = msg
    save_state(state)
    log_step("5A. Cas limite (Instantané manquant)", dt, "HANDLED", msg)
    return redirect(url_for("recovery") + "#edge")


@app.route("/recovery/use_clean_fallback", methods=["POST"])
def use_clean_fallback():
    alert = load_state().get("alert") or {}
    selection = alert.get("fallback_selection")
    if not selection:
        fb = find_healthy_fallback()
        selection = fb["selection"] if fb else None
    if not selection:
        flash("Aucun instantané sain disponible.", "error")
        return redirect(url_for("recovery"))
    ok, msg = restore_snapshot_to_isolated(selection, "5B. Repli vers un instantané sain")
    state = load_state()
    state["alert"] = None
    save_state(state)
    flash(("✅ " if ok else "❌ ") + msg, "success" if ok else "error")
    return redirect(url_for("recovery") + ("#results" if ok else "#snapshots"))


@app.route("/recovery/dismiss_alert", methods=["POST"])
def dismiss_alert():
    state = load_state()
    state["alert"] = None
    save_state(state)
    return back_to_snapshots()



@app.route("/recovery/copy", methods=["POST"])
def copy_snapshot():
    selection = request.form.get("snapshot_selection", "")
    snap_name = request.form.get("snap_name", "") or "snapshot"
    if not selection:
        flash("Choisissez un instantané à copier.", "error")
        return back_to_snapshots()
    repo, snap_id = resolve_selection(selection)
    state = load_state()
    existing = [c for c in state.get("plan_copies", []) if c.get("source_snap") == snap_id]
    copy_num = len(existing) + 1
    cname = f"{snap_name} - copy {copy_num}"
    state["plan_copies"].append({
        "name": cname,
        "source_snap": snap_id,
        "source_selection": selection,
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    })
    save_state(state)
    log_step("Copie d'instantané", 0.0, "OK", f"Copie créée : {cname}")
    flash(f"📋 Copie créée : {cname}", "success")
    return back_to_snapshots()

@app.route("/recovery/delete", methods=["POST"])
def delete_snapshot():
    copy_name = request.form.get("copy_name", "").strip()
    if copy_name:
        state = load_state()
        before_cnt = len(state.get("plan_copies", []))
        state["plan_copies"] = [c for c in state.get("plan_copies", []) if c.get("name") != copy_name]
        if len(state["plan_copies"]) < before_cnt:
            save_state(state)
            log_step("Suppression de copie", 0.0, "OK", f"Copie supprimée : {copy_name}")
            flash(f"🗑️ Copie « {copy_name} » supprimée.", "success")
        else:
            flash(f"❌ Copie « {copy_name} » introuvable.", "error")
        return back_to_snapshots()
    if not restic_available():
        flash("restic n'est pas installé ou introuvable dans le PATH.", "error")
        return back_to_snapshots()
    selection = request.form.get("snapshot_selection", "")
    if not selection:
        flash("Choisissez un instantané à supprimer.", "error")
        return back_to_snapshots()
    repo, snap_id = resolve_selection(selection)
    ok, _, err, dt = run_restic(["forget", snap_id, "--prune"], repo=repo)
    if not ok:
        msg = last_line(err, f"Échec de la suppression de l'instantané '{snap_id}'")
        log_step("Suppression d'instantané", dt, "ERROR", f"Instantané={snap_id} : {msg}")
        flash(f"❌ Impossible de supprimer l'instantané {snap_id} : {msg}", "error")
        return back_to_snapshots()

    state = load_state()
    state["snapshot_health"].pop(selection, None)
    if state.get("backup_inspection") and state["backup_inspection"].get("selection") == selection:
        state["backup_inspection"] = None
    if state.get("alert") and state["alert"].get("fallback_selection") == selection:
        state["alert"] = None
    if state.get("last_backup_snap") == snap_id:
        state["last_backup_snap"] = None
    save_state(state)
    log_step("Suppression d'instantané", dt, "OK", f"Instantané={snap_id} supprimé définitivement")
    flash(f"🗑️ Instantané {snap_id} supprimé.", "success")
    return back_to_snapshots()


@app.route("/recovery/export")
def export_report():
    """Exporte un rapport complet en Markdown (Livrable Projet 15)."""
    state = load_state()
    rr = state.get("restore_result") or {}
    inc = state.get("incident") or {}
    lines = [
        "# Rapport d'incident — Projet 15 (Restauration mesurée face à un rançongiciel)",
        f"- **Date d'export :** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **Scénario :** {state.get('scenario')}",
        f"- **Objectif RTO :** ≤ {state.get('target_rto_s')} s",
        f"- **Objectif RPO :** ≤ {state.get('target_rpo_tx')} transaction(s)",
        f"- **Rétention configurée :** {state.get('retention_keep', 0)} (0 = tout garder)",
        "",
        "## Résultats de la dernière restauration",
    ]
    if rr:
        lines.extend([
            f"- **Instantané restauré :** `{rr.get('snapshot_id')}`",
            f"- **Temps de restauration (RTO mesuré) :** {rr.get('total_rto_s')} s ({'✅ ATTEINT' if rr.get('rto_met') else '❌ DÉPASSÉ'})",
            f"- **Perte de données (RPO mesuré) :** {rr.get('lost_tx')} tx ({'✅ ATTEINT' if rr.get('rpo_met') else '❌ DÉPASSÉ'})",
            f"- **Intégrité SQLite (`PRAGMA integrity_check`) :** `{rr.get('integrity')}`",
            f"- **Erreurs clés étrangères (`foreign_key_check`) :** {rr.get('fk_errors')}",
        ])
    else:
        lines.append("_Aucune restauration effectuée pour le moment._")

    if inc and inc.get("downtime_s") is not None:
        lines.append(f"- **Indisponibilité totale (attaque → en ligne) :** {inc.get('downtime_s')} s")

    lines.extend([
        "",
        "## Journal chronométré des opérations",
        "| Heure | Étape | Durée (s) | Statut | Détails |",
        "|---|---|---|---|---|",
    ])
    for lg in state.get("timed_logs", []):
        lines.append(f"| {lg.get('time')} | {lg.get('step')} | {lg.get('duration_s')} | {lg.get('status')} | {lg.get('details')} |")

    lines.extend([
        "",
        "## Analyse Sécurité (CIA & Risque Restic)",
        "- **Confidentialité (C) :** Dépôt Restic chiffré et accès protégé par authentification.",
        "- **Intégrité (I) :** Vérification via `restic restore --verify`, `PRAGMA integrity_check` et `PRAGMA foreign_key_check`.",
        "- **Disponibilité (A) :** Restauration isolée mesurée face aux objectifs RTO/RPO.",
        "- **Question :** *« L'attaquant a aussi chiffré le dépôt Restic : votre plan survit-il ? »*",
        "  - **Réponse :** Non, si le dépôt est accessible en écriture depuis la même machine. Pour y résister, il faut appliquer la règle **3-2-1**, isoler une copie hors ligne (*air-gap*) et utiliser un stockage immuable (*append-only* / Object Lock).",
    ])

    content = "\n".join(lines)
    return Response(
        content,
        mimetype="text/markdown; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=rapport_projet15.md"},
    )


# ---- Points de terminaison de la page rançongiciel --------------------------
@app.route("/ransom/timeout", methods=["POST"])
def ransom_timeout():
    rem = attack_remaining()
    if rem is not None and rem <= 2:
        state = load_state()
        state["attack_started_at"] = (state.get("attack_started_at") or time.time()) - RANSOM_DEADLINE_S
        save_state(state)
        destroy_if_expired()
    return ("", 204)


@app.route("/ransom/decrypt", methods=["POST"])
def decrypt_with_key():
    destroy_if_expired()
    state = load_state()
    if state.get("data_destroyed"):
        flash("Trop tard — les données ont déjà été détruites.", "error")
        return redirect(url_for("login"))

    submitted_key = request.form.get("key", "").strip()
    files = locked_files()
    if not files:
        flash("Rien à déchiffrer pour le moment.", "error")
        return redirect(url_for("login"))

    try:
        cipher = Fernet(submitted_key.encode())
        cipher.decrypt(files[0].read_bytes())
    except Exception:
        flash("Clé invalide.", "error")
        return redirect(url_for("login"))

    for fpath in files:
        decrypted = cipher.decrypt(fpath.read_bytes())
        fpath.with_name(fpath.name[: -len(".locked")]).write_bytes(decrypted)
        fpath.unlink()
    note = APP_DATA_DIR / "RANSOM_NOTE.txt"
    if note.exists():
        note.unlink()

    state = load_state()
    state.update(attack_started_at=None, demo_encryption_key=None)
    save_state(state)
    log_step("Déchiffrement manuel", 0.0, "DECRYPTED", "Clé valide fournie — données restaurées directement (sans sauvegarde).")
    flash("Clé valide — portail restauré.", "success")
    return redirect(url_for("dashboard"))


@app.route("/ransom/pay", methods=["POST"])
def pay_ransom():
    destroy_if_expired()
    state = load_state()
    if state.get("data_destroyed"):
        flash("Trop tard — les données ont déjà été détruites.", "error")
        return redirect(url_for("login"))

    payment = state.get("ransom_payment") or {"attempts": 0, "success": False, "revealed_key": None, "last_message": None}
    payment["attempts"] += 1

    if payment.get("success"):
        payment["last_message"] = "Vous avez déjà reçu la clé lors d'un paiement précédent."
    elif random.random() < 0.80:
        payment["success"] = False
        payment["revealed_key"] = None
        payment["last_message"] = (
            f"Tentative de paiement #{payment['attempts']} : transaction envoyée, mais l'attaquant n'a jamais répondu. "
            "Aucune clé reçue — c'est le scénario le plus fréquent lors d'une vraie attaque."
        )
        log_step("Tentative de paiement", 0.0, "SCAMMED", payment["last_message"])
    else:
        payment["success"] = True
        payment["revealed_key"] = state.get("demo_encryption_key")
        payment["last_message"] = f"Tentative de paiement #{payment['attempts']} : l'attaquant a exceptionnellement envoyé la clé (20 % de chances)."
        log_step("Tentative de paiement", 0.0, "KEY RECEIVED", payment["last_message"])

    state = load_state()
    state["ransom_payment"] = payment
    save_state(state)
    return redirect(url_for("login"))


@app.route("/recovery/reset", methods=["POST"])
def reset_lab():
    for p in [APP_DATA_DIR, RESTIC_REPO, SECONDARY_REPO, RESTORE_DIR, TEST_DIR, EDGE_DIR, *LEGACY_DIRS]:
        remove_readonly_tree(p)
    if STATE_FILE.exists():
        STATE_FILE.unlink()
    init_database()
    flash("Laboratoire réinitialisé : base de données neuve, aucune sauvegarde.", "success")
    return redirect(url_for("recovery"))


# ==============================================================================
# Démarrage : ouvrir Chrome UNE SEULE FOIS dans un onglet
# ==============================================================================
def port_in_use(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def open_in_chrome(url: str):
    candidates = [
        os.path.expandvars(r"%ProgramFiles%\Google\Chrome\Application\chrome.exe"),
        os.path.expandvars(r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"),
        os.path.expandvars(r"%LocalAppData%\Google\Chrome\Application\chrome.exe"),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        shutil.which("google-chrome"), shutil.which("google-chrome-stable"),
        shutil.which("chromium"), shutil.which("chrome"),
    ]
    chrome = next((c for c in candidates if c and os.path.exists(c)), None)
    try:
        if chrome:
            webbrowser.register("lab-chrome", None, webbrowser.BackgroundBrowser(chrome))
            webbrowser.get("lab-chrome").open_new_tab(url)
        else:
            webbrowser.open_new_tab(url)
    except Exception as e:
        print(f"Impossible d'ouvrir le navigateur automatiquement ({e}). Ouvrez {url} manuellement.")



@app.route("/recovery/login", methods=["GET", "POST"])
def recovery_login():
    error = None
    if request.method == "POST":
        pwd = request.form.get("password", "").strip()
        if pwd == RECOVERY_PASSWORD:
            session["recovery_auth"] = True
            return redirect(url_for("recovery"))
        error = "Mot de passe de récupération invalide."
    return render_template("recovery_login.html", error=error)


@app.route("/recovery/logout")
def recovery_logout():
    session.pop("recovery_auth", None)
    return redirect(url_for("recovery_login"))


@app.route("/recovery/dismiss_plan_popup", methods=["POST"])
def dismiss_plan_popup():
    state = load_state()
    state["plan_popup"] = None
    save_state(state)
    return ("", 204)


@app.route("/recovery/apply_plan", methods=["POST"])
def apply_plan():
    data = request.get_json(silent=True) or {}
    snap_name = data.get("snap_name") or "snapshot"
    selection = data.get("selection") or ""
    repo, snap_id = resolve_selection(selection) if selection else (RESTIC_REPO, snap_name)
    state = load_state()
    copies = [f"{snap_name} - copy 1", f"{snap_name} - copy 2"]
    for cname in copies:
        state["plan_copies"].append({
            "name": cname,
            "source_snap": snap_id,
            "source_selection": selection or f"main::{snap_id}",
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        })
    state["plan_popup"] = None
    save_state(state)
    log_step("Plan 1-2-3 appliqué", 0.0, "OK", f"2 copies créées : {', '.join(copies)}")
    return {"ok": True, "message": f"Plan 1, 2, 3 appliqué ! 2 copies créées : {copies[0]} et {copies[1]}."}


if __name__ == "__main__":
    if port_in_use(HOST, PORT):
        print(f"Le laboratoire tourne déjà sur http://{HOST}:{PORT}/ — aucune nouvelle fenêtre ouverte.")
        sys.exit(0)

    if not APP_DATA_DIR.exists() or (not DB_PATH.exists() and not locked_files() and not load_state().get("data_destroyed")):
        init_database()

    url_notes = f"http://{HOST}:{PORT}/login"
    url_recovery = f"http://{HOST}:{PORT}/recovery/login"
    if os.environ.get("NO_BROWSER") != "1":
        threading.Timer(1.0, open_in_chrome, args=(url_notes,)).start()
        threading.Timer(1.5, open_in_chrome, args=(url_recovery,)).start()
    print(f"Portail notes : {url_notes} | Console récupération : {url_recovery}  (Ctrl+C pour arrêter)")
    app.run(host=HOST, port=PORT, debug=os.environ.get("FLASK_DEBUG") == "1", use_reloader=False)