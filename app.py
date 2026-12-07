from pathlib import Path
import tempfile
import shutil
import zipfile
import stat
import hashlib
from datetime import datetime
import sys

import pandas as pd
import streamlit as st

from modules.analysis import (
    build_inventory,
    verify_reference_hashes,
    compare_router_configs,
    analyze_wifi_csv,
    analyze_browser_artifacts,
    build_timeline,
)

from modules.aes_analysis import analyze_aes_lab
from modules.report import generate_pdf_report

from modules.memory_analysis import (
    run_volatility_plugin,
    VOLATILITY_PLUGINS,
    volatility_available,
)

# Disk analysis is an optional module while the disk-forensics component
# is being completed. Its absence must not prevent the rest of the app
# from starting.
try:
    from modules.disk_analysis import analyze_disk_image
except ImportError:
    analyze_disk_image = None


# =========================================================
# CONFIGURATION
# =========================================================

st.set_page_config(
    page_title="ForensicLab | Digital Forensics",
    page_icon="🛡️",
    layout="wide",
)


# =========================================================
# DESIGN
# =========================================================

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

html, body, [class*="css"] {
    font-family: Inter, sans-serif;
}

.stApp {
    background: radial-gradient(
        circle at 80% 0%,
        #102d58 0,
        #071a35 35%,
        #061329 75%
    );
    color: #eef5ff;
}

[data-testid="stHeader"] {
    background: rgba(0,0,0,0);
}

[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #07152f, #061126);
    border-right: 1px solid #1c4d83;
}

[data-testid="stSidebar"] * {
    color: #eaf3ff !important;
}

.block-container {
    padding-top: 1.2rem;
    max-width: 1500px;
}

h1, h2, h3 {
    color: #f4f8ff !important;
}

p, label, span {
    color: #dceaff;
}

.hero {
    background: linear-gradient(
        105deg,
        rgba(4,17,42,.98),
        rgba(8,58,115,.86)
    );
    border: 1px solid #1c5a9a;
    border-radius: 22px;
    padding: 28px 32px;
    box-shadow: 0 16px 50px #020b1b;
    margin-bottom: 18px;
}

.hero h1 {
    font-size: clamp(2rem,4vw,3.3rem);
    margin: 0;
    font-weight: 800;
    letter-spacing: -1.5px;
}

.hero h1 span {
    color: #24b8ff;
}

.hero p {
    color: #b9d9ff;
    margin: 8px 0 0 0;
    font-size: 1.05rem;
}

.kicker {
    color: #32c5ff;
    text-transform: uppercase;
    letter-spacing: 2px;
    font-size: .72rem;
    font-weight: 700;
}

.metric {
    background: linear-gradient(145deg, #0c2d58, #0a2144);
    border: 1px solid #1c5a95;
    border-radius: 16px;
    padding: 16px 18px;
    min-height: 112px;
    box-shadow: 0 8px 24px #020b1b66;
}

.metric .value {
    font-size: 2rem;
    font-weight: 800;
    color: #fff;
}

.metric .label {
    color: #b8d6f7;
    font-size: .84rem;
}

.panel {
    background: rgba(9,29,58,.88);
    border: 1px solid #1a4d80;
    border-radius: 18px;
    padding: 18px 20px;
    box-shadow: 0 8px 26px #020b1b55;
}

.panel-title {
    font-size: 1.08rem;
    font-weight: 700;
    color: #f4f8ff;
    margin-bottom: 12px;
}

.module {
    background: linear-gradient(145deg, #102e58, #0c2142);
    border: 1px solid #244d7b;
    border-radius: 14px;
    padding: 14px;
    text-align: center;
    min-height: 94px;
}

.module .ico {
    font-size: 1.5rem;
}

.module .name {
    font-weight: 600;
    color: #eaf4ff;
    margin-top: 5px;
}

.status {
    display: inline-block;
    padding: 5px 10px;
    border-radius: 30px;
    background: #063d36;
    color: #55e6b0;
    border: 1px solid #08785f;
    font-size: .78rem;
}

div.stButton > button {
    background: linear-gradient(90deg, #0878f9, #13a6e8);
    color: white;
    border: 0;
    border-radius: 10px;
    font-weight: 700;
    min-height: 2.6rem;
}

div.stButton > button:hover {
    background: linear-gradient(90deg, #1595ff, #20c4ff);
    color: white;
    border: 0;
}

.stDownloadButton button {
    background: linear-gradient(90deg, #07865d, #13b77c) !important;
    color: white !important;
    border: 0 !important;
    border-radius: 10px !important;
    font-weight: 700 !important;
}

[data-testid="stFileUploader"] {
    background: #0b2345;
    border: 1px dashed #3476ad;
    border-radius: 14px;
    padding: 12px;
}

[data-testid="stDataFrame"] {
    border: 1px solid #214e7d;
    border-radius: 10px;
    overflow: hidden;
}

hr {
    border-color: #1a4775;
}

.small-muted {
    color: #9ebddd;
    font-size: .82rem;
}
</style>
"""

st.markdown(CSS, unsafe_allow_html=True)


# =========================================================
# HASH AND CHAIN OF CUSTODY
# =========================================================

def sha256_file(file_path, chunk_size=1024 * 1024):
    """Calculate SHA-256 without loading the whole file into memory."""
    digest = hashlib.sha256()

    with open(file_path, "rb") as file:
        while True:
            chunk = file.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)

    return digest.hexdigest()


def current_timestamp():
    """Return local timezone-aware timestamp."""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def record_custody(
    action,
    details,
    file_path=None,
    supplied_hash=None,
    file_name=None,
    file_size=None,
    invalidate_report=True,
):
    """Add an event to the evidence chain-of-custody log."""

    file_name_from_path = ""
    file_size_from_path = ""
    evidence_hash = supplied_hash or ""

    if file_path:
        path = Path(file_path)

        file_name_from_path = path.name

        if path.is_file():
            file_size_from_path = path.stat().st_size

            if not evidence_hash:
                try:
                    evidence_hash = sha256_file(path)
                except Exception:
                    evidence_hash = "Calcul impossible"

    if file_name is not None:
        file_name = str(file_name)
    if file_size is not None:
        file_size = int(file_size)

    record = {
        "Date/heure": current_timestamp(),
        "Opération": str(action),
        "Détails": str(details),
        "Fichier": file_name if file_name is not None else file_name_from_path,
        "Taille (octets)": file_size if file_size is not None else file_size_from_path,
        "SHA-256": evidence_hash,
    }

    st.session_state.custody_records.append(record)
    if invalidate_report:
        st.session_state.report_bytes = None


def refresh_memory_hash(force=False):
    """Calculate SHA-256 only when the memory file has changed."""

    memory_path = st.session_state.memory_path

    if not memory_path:
        st.session_state.memory_hash_info = None
        return None

    path = Path(memory_path)

    if not path.is_file():
        st.session_state.memory_hash_info = None
        return None

    stat_result = path.stat()
    cached = st.session_state.memory_hash_info or {}
    unchanged = (
        cached.get("_path") == str(path)
        and cached.get("_size") == stat_result.st_size
        and cached.get("_mtime_ns") == stat_result.st_mtime_ns
        and cached.get("SHA-256")
    )

    if unchanged and not force:
        return cached

    digest = sha256_file(path)
    info = {
        "Fichier": path.name,
        "Chemin": str(path),
        "Taille (octets)": stat_result.st_size,
        "SHA-256": digest,
        "Date de calcul": current_timestamp(),
        "Méthode": "SHA-256",
        "Vérification de référence": (
            "Non effectuée — aucune empreinte de référence indépendante fournie."
        ),
        "_path": str(path),
        "_size": stat_result.st_size,
        "_mtime_ns": stat_result.st_mtime_ns,
    }

    st.session_state.memory_hash_info = info
    return info


def copy_uploaded_file_and_hash(upload, destination, chunk_size=1024 * 1024):
    """Stream an uploaded file to disk while calculating SHA-256."""
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = destination.with_name(destination.name + ".part")
    digest = hashlib.sha256()
    total = 0

    upload.seek(0)
    try:
        with temporary_path.open("wb") as output:
            while True:
                chunk = upload.read(chunk_size)
                if not chunk:
                    break
                output.write(chunk)
                digest.update(chunk)
                total += len(chunk)
            output.flush()
        temporary_path.replace(destination)
    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise
    finally:
        upload.seek(0)

    return digest.hexdigest(), total


def safe_upload_name(name):
    """Return a basename safe on both Windows and POSIX systems."""
    normalized = str(name or "").replace("\\", "/").split("/")[-1]
    normalized = normalized.strip().replace("\x00", "")
    if not normalized or normalized in {".", ".."}:
        raise ValueError("Nom de fichier invalide.")
    return normalized


def unique_destination(directory, filename):
    """Avoid overwriting previously acquired evidence files."""
    directory = Path(directory)
    candidate = directory / filename
    if not candidate.exists():
        return candidate

    stem, suffix = candidate.stem, candidate.suffix
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    return directory / f"{stem}_{stamp}{suffix}"


# =========================================================
# SESSION STATE
# =========================================================

def init_state():

    defaults = {
        "step": "Dashboard",
        "workdir": None,
        "inventory": None,
        "hash_checks": None,
        "analysis": {},
        "timeline": None,
        "aes": None,
        "memory_outputs": {},
        "memory_path": None,
        "memory_hash_info": None,
        "disk_path": None,
        "disk_hash_info": None,
        "disk_outputs": {},
        "custody_records": [],
        "report_bytes": None,
        "archive_name": None,
    }

    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def reset_analysis():

    st.session_state.inventory = None
    st.session_state.hash_checks = None
    st.session_state.analysis = {}
    st.session_state.timeline = None
    st.session_state.aes = None
    st.session_state.memory_outputs = {}
    st.session_state.memory_path = None
    st.session_state.memory_hash_info = None
    st.session_state.disk_path = None
    st.session_state.disk_hash_info = None
    st.session_state.disk_outputs = {}
    st.session_state.custody_records = []
    st.session_state.report_bytes = None


init_state()


# =========================================================
# SAFE ZIP EXTRACTION
# =========================================================

def safe_extract_zip(
    upload,
    destination,
    max_files=5000,
    max_total=1_000_000_000,
    max_one=300_000_000,
):
    """Safely extract a ZIP without path traversal or archive overwrite."""
    upload.seek(0)
    base = Path(destination).resolve()
    base.mkdir(parents=True, exist_ok=True)
    total_size = 0
    seen_names = set()
    extracted_files = []

    with zipfile.ZipFile(upload) as archive:
        infos = archive.infolist()
        if len(infos) > max_files:
            raise ValueError("L'archive contient trop d'entrées.")

        validated = []
        for info in infos:
            raw_name = info.filename
            if not raw_name or "\x00" in raw_name:
                raise ValueError("Nom de fichier invalide dans l'archive.")

            normalized = raw_name.replace("\\", "/")
            if (
                normalized.startswith("/")
                or normalized.startswith("//")
                or (len(normalized) >= 2 and normalized[1] == ":")
            ):
                raise ValueError("Chemin absolu interdit dans l'archive.")

            parts = [part for part in normalized.split("/") if part not in {"", "."}]
            if not parts or any(part == ".." for part in parts):
                raise ValueError("Chemin dangereux détecté dans l'archive.")
            if any(":" in part for part in parts):
                raise ValueError("Chemin avec flux alternatif interdit.")

            normalized_name = "/".join(parts)
            collision_key = normalized_name.casefold()
            if collision_key in seen_names:
                raise ValueError("Entrées ZIP dupliquées ou ambiguës détectées.")
            seen_names.add(collision_key)

            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise ValueError("Lien symbolique refusé.")
            if mode not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise ValueError("Type de fichier spécial refusé.")
            if info.flag_bits & 0x1:
                raise ValueError("Archive chiffrée non prise en charge.")

            total_size += info.file_size
            if info.file_size > max_one or total_size > max_total:
                raise ValueError("Taille de l'archive supérieure à la limite autorisée.")

            target = (base / Path(*parts)).resolve()
            if base != target and base not in target.parents:
                raise ValueError("Chemin hors du dossier d'extraction.")

            validated.append((info, target, info.is_dir() or normalized.endswith("/")))

        for info, target, is_directory in validated:
            if is_directory:
                target.mkdir(parents=True, exist_ok=True)
                continue

            target.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with archive.open(info, "r") as source, target.open("xb") as output:
                while True:
                    chunk = source.read(1024 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_one or written > info.file_size:
                        raise ValueError("Taille réelle d'une entrée ZIP invalide.")
                    output.write(chunk)

            if written != info.file_size:
                raise ValueError("Taille extraite différente de la taille annoncée.")
            extracted_files.append(target)

    if not extracted_files:
        raise ValueError("L'archive ZIP ne contient aucun fichier exploitable.")

    return extracted_files


# =========================================================
# HELPER FUNCTIONS
# =========================================================

def show_dataframe(dataframe):

    if dataframe is None:
        st.info("Aucune donnée disponible.")
        return

    if not isinstance(dataframe, pd.DataFrame):
        dataframe = pd.DataFrame(dataframe)

    if dataframe.empty:
        st.info("Aucun résultat disponible.")
        return

    st.dataframe(
        dataframe,
        use_container_width=True,
        hide_index=True,
    )


def clear_report():
    st.session_state.report_bytes = None


def get_files(directory):
    if directory is None or not Path(directory).exists():
        return []

    return sorted(
        path for path in Path(directory).rglob("*")
        if path.is_file()
    )


# =========================================================
# SIDEBAR NAVIGATION
# =========================================================

with st.sidebar:

    st.html("""
        <div style="text-align:center; padding:12px 0 20px;">
            <div style="font-size:3rem;">🛡️</div>
            <div style="font-size:1.55rem; font-weight:800; color:white;">
                Forensic<span style="color:#26baff;">Lab</span>
            </div>
            <div style="color:#9caec2; font-size:0.85rem; margin-top:5px;">
                Digital Forensics Platform
            </div>
        </div>
    """)

    st.markdown("---")

    pages = [
        "Dashboard",
        "Gestion des preuves",
        "Vérification d'intégrité",
        "Analyse AES",
        "Analyse Navigateur",
        "Analyse Réseau",
        "Memory Dump Analysis",
        "Disk Forensics",
        "Chronologie",
        "Génération de rapport",
    ]

    page_icons = {
        "Dashboard": "⌂",
        "Gestion des preuves": "📁",
        "Vérification d'intégrité": "🛡️",
        "Analyse AES": "🔐",
        "Analyse Navigateur": "🌐",
        "Analyse Réseau": "📡",
        "Memory Dump Analysis": "🧠",
        "Disk Forensics": "💽",
        "Chronologie": "◷",
        "Génération de rapport": "📄",
    }

    for page in pages:
        if st.button(
            f"{page_icons[page]}  {page}",
            key="nav_" + page,
            use_container_width=True,
        ):
            st.session_state.step = page
            st.rerun()

    st.markdown("---")

    st.markdown(
        "<div class='small-muted'>Analyser • Vérifier • Documenter</div>",
        unsafe_allow_html=True,
    )

    st.caption(
        "Prototype local — analyse des copies importées"
    )


# =========================================================
# ACTIVE CASE
# =========================================================

root = (
    Path(st.session_state.workdir)
    if st.session_state.workdir
    else None
)

if root is not None and not root.exists():

    st.session_state.workdir = None
    st.session_state.archive_name = None
    root = None

active_files = get_files(root)
active_file_count = len(active_files)

file_count = (
    len(st.session_state.inventory)
    if st.session_state.inventory is not None
    else active_file_count
)

hash_checks = st.session_state.hash_checks or []

hash_ok = sum(
    1 for item in hash_checks
    if item.get("Résultat") == "Conforme"
)

event_count = (
    len(st.session_state.timeline)
    if st.session_state.timeline is not None
    else 0
)

analysis_data = st.session_state.analysis
analysis_count = sum([
    bool("Historique de navigation" in analysis_data or
         "Métadonnées des connexions" in analysis_data),
    bool("Comparaison routeur" in analysis_data or
         "Événements Wi-Fi" in analysis_data or
         "Diagnostic réseau" in analysis_data),
    st.session_state.aes is not None,
    bool(st.session_state.memory_outputs),
    bool(st.session_state.disk_outputs),
    st.session_state.timeline is not None,
])


# =========================================================
# PAGE 1 - DASHBOARD
# =========================================================

if st.session_state.step == "Dashboard":

    st.html("""
    <div class="hero">
        <div class="kicker">Digital investigation workspace</div>
        <h1>Forensic<span>Lab</span></h1>
        <p>
            Plateforme intelligente d'analyse
            d'investigations numériques
        </p>
        <p style="color:#27c4ff;font-style:italic">
            « Des preuves fiables pour une justice éclairée »
        </p>
    </div>
    """)

    integrity_value = (
        f"{(hash_ok / len(hash_checks) * 100):.0f}%"
        if hash_checks
        else "—"
    )

    metrics = [
        ("📁", "1" if root else "0", "Affaire chargée"),
        ("▤", str(file_count), "Fichiers inventoriés"),
        ("🛡️", integrity_value, "Concordance des références"),
        ("◷", str(event_count), "Événements chronologiques"),
        ("▣", str(analysis_count), "Modules exécutés"),
    ]

    columns = st.columns(5)

    for column, (icon, value, label) in zip(columns, metrics):
        with column:
            st.html(f"""
            <div class="metric">
                <div style="font-size:1.35rem">{icon}</div>
                <div class="value">{value}</div>
                <div class="label">{label}</div>
            </div>
            """)

    st.write("")

    left, right = st.columns([1.1, 1])

    with left:

        st.markdown(
            '<div class="panel"><div class="panel-title">▣ Modules d’analyse</div>',
            unsafe_allow_html=True,
        )

        module_items = [
            ("📁", "Gestion des preuves"),
            ("🛡️", "SHA-256 Intégrité"),
            ("🔐", "Analyse AES"),
            ("🌐", "Analyse Navigateur"),
            ("📡", "Analyse Réseau"),
            ("🧠", "Memory Dump"),
            ("💽", "Disk Forensics"),
            ("◷", "Chronologie"),
            ("📄", "Rapport PDF"),
        ]

        columns = st.columns(2)

        for index, (icon, name) in enumerate(module_items):
            with columns[index % 2]:

                st.html(f"""
                <div class="module">
                    <div class="ico">{icon}</div>
                    <div class="name">{name}</div>
                </div>
                """)

                st.write("")

        st.markdown("</div>", unsafe_allow_html=True)

    with right:

        st.markdown(
            '<div class="panel"><div class="panel-title">◉ État de l’investigation</div>',
            unsafe_allow_html=True,
        )

        if root:

            st.markdown(
                '<span class="status">● Archive importée</span>',
                unsafe_allow_html=True,
            )

            st.write(
                f"Archive : {st.session_state.archive_name or 'Archive TP'}"
            )

            st.write(
                f"Fichiers extraits : {active_file_count}"
            )

            st.info(
                "Utilisez le menu latéral pour lancer les analyses."
            )

        else:

            st.warning(
                "Aucune affaire chargée. "
                "Ouvrez « Gestion des preuves » pour importer "
                "l'archive ZIP du TP."
            )

        st.markdown("</div>", unsafe_allow_html=True)

    st.write("")

    st.markdown(
        '<div class="panel"><div class="panel-title">◷ Activité récente</div>',
        unsafe_allow_html=True,
    )

    recent = []
    if "Historique de navigation" in st.session_state.analysis or "Métadonnées des connexions" in st.session_state.analysis:
        recent.append("Analyse navigateur")
    if "Comparaison routeur" in st.session_state.analysis or "Événements Wi-Fi" in st.session_state.analysis or "Diagnostic réseau" in st.session_state.analysis:
        recent.append("Analyse réseau")
    if st.session_state.aes:
        recent.append("Analyse AES")
    if st.session_state.memory_outputs:
        recent.append("Analyse mémoire")
    if st.session_state.disk_outputs:
        recent.append("Analyse disque")
    if st.session_state.timeline is not None:
        recent.append("Chronologie")

    if recent:
        for name in recent:
            st.write("•", name, "— Analyse disponible")
    else:
        st.caption("Aucune analyse exécutée pour le moment.")

    st.markdown("</div>", unsafe_allow_html=True)


# =========================================================
# PAGE 2 - EVIDENCE MANAGEMENT
# =========================================================

elif st.session_state.step == "Gestion des preuves":

    st.title("📁 Gestion des preuves")

    st.write(
        "Importez une archive ZIP de laboratoire. "
        "L'application travaille sur une copie extraite "
        "et ne modifie pas l'archive originale."
    )

    upload = st.file_uploader(
        "Choisir l'archive ZIP du TP",
        type=["zip"],
        key="evidence_zip_uploader",
    )

    if upload is not None:
        st.caption(
            f"Fichier sélectionné : {upload.name} "
            f"({upload.size:,} octets)"
        )

    if upload is not None and st.button(
        "Importer l'affaire",
        type="primary",
    ):

        temp_dir = Path(
            tempfile.mkdtemp(prefix="forensiclab_")
        )

        old_workdir = st.session_state.workdir
        upload.seek(0)
        archive_digest = hashlib.sha256()
        while True:
            archive_chunk = upload.read(1024 * 1024)
            if not archive_chunk:
                break
            archive_digest.update(archive_chunk)
        archive_hash = archive_digest.hexdigest()
        upload.seek(0)

        try:

            extracted_files = safe_extract_zip(
                upload,
                temp_dir,
            )

            st.session_state.workdir = str(temp_dir)
            st.session_state.archive_name = upload.name

            reset_analysis()

            record_custody(
                "Importation de l'archive",
                (
                    f"Archive ZIP importée et extraite dans une copie "
                    f"de travail. Nombre de fichiers extraits : "
                    f"{len(extracted_files)}."
                ),
                supplied_hash=archive_hash,
                file_name=upload.name,
                file_size=upload.size,
            )

            if (
                old_workdir
                and Path(old_workdir).resolve() != temp_dir.resolve()
            ):
                shutil.rmtree(
                    old_workdir,
                    ignore_errors=True,
                )

            st.success(
                f"Archive importée avec succès : "
                f"{len(extracted_files)} fichiers extraits."
            )

            st.rerun()

        except Exception as error:

            shutil.rmtree(
                temp_dir,
                ignore_errors=True,
            )

            st.error(
                f"Échec de l'importation : {error}"
            )

    current_workdir = st.session_state.workdir

    current_root = (
        Path(current_workdir)
        if current_workdir
        else None
    )

    if current_root is not None and current_root.exists():

        current_files = get_files(current_root)

        st.markdown(
            '<div class="panel">',
            unsafe_allow_html=True,
        )

        st.markdown("**Affaire active**")

        st.write(
            st.session_state.archive_name or "Archive importée"
        )

        st.write(
            f"Répertoire de travail : `{current_root}`"
        )

        st.success(
            f"Fichiers trouvés : {len(current_files)}"
        )

        with st.expander("Afficher les fichiers", expanded=True):

            if current_files:

                file_names = [
                    str(path.relative_to(current_root))
                    for path in current_files
                ]

                st.code("\n".join(file_names[:500]))

                if len(file_names) > 500:
                    st.caption(
                        f"Affichage limité aux 500 premiers fichiers "
                        f"sur {len(file_names)}."
                    )

            else:
                st.warning(
                    "Aucun fichier trouvé dans le dossier extrait."
                )

        st.markdown("</div>", unsafe_allow_html=True)

    else:

        st.info(
            "Aucune archive active. Sélectionnez le ZIP "
            "puis cliquez sur « Importer l'affaire »."
        )


# =========================================================
# PAGE 3 - SHA256 INTEGRITY
# =========================================================

elif st.session_state.step == "Vérification d'intégrité":

    st.title("🛡️ Vérification d'intégrité")

    if not root:

        st.warning(
            "Importez d'abord une archive dans Gestion des preuves."
        )

    else:

        if st.button(
            "Calculer l'inventaire SHA-256",
            type="primary",
        ):

            with st.spinner("Calcul des empreintes SHA-256..."):

                st.session_state.inventory = build_inventory(root)

                st.session_state.hash_checks = verify_reference_hashes(
                    root,
                    st.session_state.inventory,
                )

                record_custody(
                    "Inventaire SHA-256",
                    (
                        f"Calcul de l'inventaire des fichiers. "
                        f"Nombre de fichiers : "
                        f"{len(st.session_state.inventory)}."
                    ),
                )

                clear_report()

        if st.session_state.inventory is not None:

            st.success(
                f"{len(st.session_state.inventory)} fichiers inventoriés."
            )

            st.subheader("Inventaire des fichiers")

            show_dataframe(
                pd.DataFrame(st.session_state.inventory)
            )

            st.subheader(
                "Comparaison avec les empreintes fournies"
            )

            show_dataframe(
                pd.DataFrame(st.session_state.hash_checks or [])
            )

            csv_data = (
                pd.DataFrame(st.session_state.inventory)
                .to_csv(index=False)
                .encode("utf-8-sig")
            )

            st.download_button(
                "Télécharger l'inventaire CSV",
                csv_data,
                "forensiclab_inventory.csv",
                "text/csv",
            )


# =========================================================
# PAGE 4 - AES ANALYSIS
# =========================================================

elif st.session_state.step == "Analyse AES":

    st.title("🔐 Analyse cryptographique AES")

    st.write(
        "Validation des paramètres AES et analyse "
        "des candidats du laboratoire."
    )

    if not root:

        st.warning("Importez d'abord une archive.")

    else:

        if st.button(
            "Lancer la validation AES",
            type="primary",
        ):

            with st.spinner(
                "Validation des données AES de laboratoire..."
            ):

                try:

                    st.session_state.aes = analyze_aes_lab(root)

                    record_custody(
                        "Analyse AES",
                        "Exécution du module d'analyse AES du laboratoire.",
                    )

                    clear_report()

                    st.success("Analyse AES terminée.")

                except Exception as error:

                    st.error(
                        f"Erreur pendant l'analyse AES : {error}"
                    )

        if st.session_state.aes:

            for title, dataframe in st.session_state.aes.items():

                st.subheader(title)
                show_dataframe(dataframe)

            candidate_table = st.session_state.aes.get(
                "Test des candidats"
            )

            if candidate_table is None:
                candidate_table = st.session_state.aes.get(
                    "Test des candidats (valeurs masquées)"
                )

            if isinstance(candidate_table, pd.DataFrame):

                st.markdown("### Résultats C1 à C6")

                st.caption(
                    "Les valeurs des candidats ne sont pas affichées."
                )

                show_dataframe(candidate_table)

                st.metric(
                    "Nombre de candidats analysés",
                    len(candidate_table),
                )

            st.caption(
                "Les valeurs candidates et secrets ne sont jamais "
                "affichés dans l'interface."
            )

        else:

            st.info(
                "Cliquez sur « Lancer la validation AES » "
                "pour afficher les paramètres et les résultats."
            )


# =========================================================
# PAGE 5 - BROWSER ANALYSIS
# =========================================================

elif st.session_state.step == "Analyse Navigateur":

    st.title("🌐 Analyse des artefacts navigateur")

    if not root:

        st.warning("Importez d'abord une archive.")

    else:

        if st.button(
            "Analyser les artefacts navigateur",
            type="primary",
        ):

            with st.spinner(
                "Analyse des bases de données du navigateur..."
            ):

                try:

                    history, login_metadata = analyze_browser_artifacts(
                        root
                    )

                    st.session_state.analysis[
                        "Historique de navigation"
                    ] = history

                    st.session_state.analysis[
                        "Métadonnées des connexions"
                    ] = login_metadata

                    record_custody(
                        "Analyse navigateur",
                        (
                            "Analyse de l'historique et des métadonnées "
                            "de connexion. Les valeurs des mots de passe "
                            "ne sont pas extraites ni affichées."
                        ),
                    )

                    clear_report()

                    st.success("Analyse navigateur terminée.")

                except Exception as error:

                    st.error(
                        f"Erreur d'analyse : {error}"
                    )

        for name in [
            "Historique de navigation",
            "Métadonnées des connexions",
        ]:

            if name in st.session_state.analysis:

                st.subheader(name)

                show_dataframe(
                    st.session_state.analysis[name]
                )

        st.caption(
            "Les champs de mots de passe ne sont pas lus ni affichés."
        )


# =========================================================
# PAGE 6 - NETWORK ANALYSIS
# =========================================================

elif st.session_state.step == "Analyse Réseau":

    st.title("📡 Analyse réseau")

    if not root:

        st.warning("Importez d'abord une archive.")

    else:

        if st.button(
            "Lancer l'analyse réseau",
            type="primary",
        ):

            results = {}
            diagnostics = []

            router_references = list(root.rglob("router_reference.cfg"))
            router_labs = list(root.rglob("router_lab.cfg"))

            if router_references and router_labs:
                try:
                    results["Comparaison routeur"] = compare_router_configs(
                        router_references[0],
                        router_labs[0],
                    )
                    diagnostics.append({"Élément": "Configurations routeur", "État": "Analysées"})
                except Exception as error:
                    diagnostics.append({"Élément": "Configurations routeur", "État": f"Erreur : {error}"})
            else:
                missing = []
                if not router_references:
                    missing.append("router_reference.cfg")
                if not router_labs:
                    missing.append("router_lab.cfg")
                diagnostics.append({
                    "Élément": "Configurations routeur",
                    "État": "Fichier(s) manquant(s) : " + ", ".join(missing),
                })

            wifi_files = list(root.rglob("wifi_events.csv"))
            if wifi_files:
                try:
                    results["Événements Wi-Fi"] = analyze_wifi_csv(wifi_files[0])
                    diagnostics.append({"Élément": "Événements Wi-Fi", "État": "Analysés"})
                except Exception as error:
                    diagnostics.append({"Élément": "Événements Wi-Fi", "État": f"Erreur : {error}"})
            else:
                diagnostics.append({"Élément": "Événements Wi-Fi", "État": "wifi_events.csv introuvable"})

            results["Diagnostic réseau"] = pd.DataFrame(diagnostics)

            st.session_state.analysis.update(results)

            record_custody(
                "Analyse réseau",
                (
                    "Recherche et analyse des configurations routeur "
                    "et des événements Wi-Fi disponibles."
                ),
            )

            clear_report()

            if results:
                st.success("Analyse réseau terminée.")
            else:
                st.warning(
                    "Aucun artefact réseau reconnu dans l'archive."
                )

        router_result = st.session_state.analysis.get(
            "Comparaison routeur"
        )

        wifi_result = st.session_state.analysis.get(
            "Événements Wi-Fi"
        )
        network_diagnostic = st.session_state.analysis.get("Diagnostic réseau")

        if router_result is not None:

            st.subheader(
                "Comparaison des configurations routeur"
            )

            if isinstance(router_result, pd.DataFrame):

                if router_result.empty:
                    st.success(
                        "Aucune différence détectée entre "
                        "les configurations comparées."
                    )
                else:
                    show_dataframe(router_result)

            else:
                st.info(str(router_result))

        if wifi_result is not None:

            st.subheader("Événements Wi-Fi")
            show_dataframe(wifi_result)

        if network_diagnostic is not None:
            st.subheader("État des artefacts réseau")
            show_dataframe(network_diagnostic)

        if router_result is None and wifi_result is None and network_diagnostic is None:

            st.info(
                "Cliquez sur « Lancer l'analyse réseau » "
                "pour rechercher les artefacts disponibles."
            )


# =========================================================
# PAGE 7 - MEMORY DUMP ANALYSIS
# =========================================================

elif st.session_state.step == "Memory Dump Analysis":

    st.title("🧠 Memory Dump Analysis")

    st.write(
        "Analyse d'une copie d'image mémoire avec Volatility 3."
    )

    st.info(
        "Utilisez uniquement une image mémoire acquise légalement. "
        "Les résultats peuvent contenir des informations sensibles."
    )

    if not root:

        st.warning(
            "Importez d'abord une archive dans Gestion des preuves."
        )

    else:

        memory_upload = st.file_uploader(
            "Charger une image mémoire (.raw, .mem, .dmp, .vmem)",
            type=["raw", "mem", "dmp", "vmem"],
            key="memory_dump_upload",
        )

        if memory_upload is not None:

            st.caption(
                f"{memory_upload.name} — "
                f"{memory_upload.size:,} octets"
            )

            if st.button(
                "Enregistrer l'image mémoire",
                type="primary",
            ):

                memory_dir = root / "memory_dumps"

                memory_dir.mkdir(
                    parents=True,
                    exist_ok=True,
                )

                safe_name = safe_upload_name(memory_upload.name)
                destination = unique_destination(memory_dir, safe_name)
                memory_digest, memory_size = copy_uploaded_file_and_hash(memory_upload, destination)

                st.session_state.memory_path = str(destination)
                st.session_state.memory_outputs = {}

                # The upload was hashed during the streaming copy, so do not
                # read the large image a second time just to initialize the cache.
                memory_stat = destination.stat()
                memory_info = {
                    "Fichier": destination.name,
                    "Chemin": str(destination),
                    "Taille (octets)": memory_stat.st_size,
                    "SHA-256": memory_digest,
                    "Date de calcul": current_timestamp(),
                    "Méthode": "SHA-256",
                    "Vérification de référence": (
                        "Non effectuée — aucune empreinte de référence indépendante fournie."
                    ),
                    "_path": str(destination),
                    "_size": memory_stat.st_size,
                    "_mtime_ns": memory_stat.st_mtime_ns,
                }
                st.session_state.memory_hash_info = memory_info

                # The new memory file must be included in the inventory.
                st.session_state.inventory = None
                st.session_state.hash_checks = None

                record_custody(
                    "Ajout d'une image mémoire",
                    (
                        "Image mémoire copiée dans le dossier de travail. "
                        "Une empreinte SHA-256 a été calculée."
                    ),
                    file_path=destination,
                    supplied_hash=(
                        memory_info["SHA-256"]
                        if memory_info
                        else None
                    ),
                )

                clear_report()

                st.success(
                    "Image mémoire enregistrée et empreinte SHA-256 calculée."
                )

        memory_path = st.session_state.memory_path

        if memory_path and Path(memory_path).is_file():

            memory_path_obj = Path(memory_path)

            st.write(
                f"**Image sélectionnée :** {memory_path_obj.name}"
            )

            # Reuse the cached hash unless file metadata indicates a change.
            memory_info = refresh_memory_hash()

            if memory_info:

                st.subheader("Empreinte SHA-256 de l'image mémoire")

                st.code(
                    memory_info["SHA-256"],
                    language="text",
                )

                col1, col2 = st.columns(2)

                with col1:
                    st.metric(
                        "Taille de l'image",
                        f'{memory_info["Taille (octets)"]:,} octets',
                    )

                with col2:
                    st.metric(
                        "Algorithme",
                        memory_info["Méthode"],
                    )

                st.caption(
                    "Cette empreinte identifie le fichier au moment du calcul. "
                    "Elle ne constitue pas une comparaison avec une référence "
                    "indépendante."
                )

            if not volatility_available():

                st.error(
                    "Volatility 3 n'est pas installé dans cet "
                    "environnement Python."
                )

                st.code(
                    f'"{sys.executable}" -m pip install volatility3',
                    language="bash",
                )
                st.caption("La commande utilise l’interpréteur Python actif sur Windows et Ubuntu.")

            else:

                selected_plugins = st.multiselect(
                    "Modules d'analyse",
                    options=list(VOLATILITY_PLUGINS.keys()),
                    default=[
                        "windows.info",
                        "windows.pslist",
                        "windows.pstree",
                        "windows.netscan",
                    ],
                    format_func=lambda item:
                        f"{item} — {VOLATILITY_PLUGINS[item]}",
                )

                if st.button(
                    "Lancer l'analyse mémoire",
                    type="primary",
                    disabled=not selected_plugins,
                ):

                    results = {}

                    progress = st.progress(0)
                    status = st.empty()

                    for index, plugin in enumerate(selected_plugins):

                        status.write(f"Exécution : {plugin}")

                        try:

                            results[plugin] = run_volatility_plugin(
                                memory_path,
                                plugin,
                            )

                        except Exception as error:

                            results[plugin] = (
                                f"Échec de l'analyse : {error}"
                            )

                        progress.progress(
                            (index + 1) / len(selected_plugins)
                        )

                    st.session_state.memory_outputs = results

                    record_custody(
                        "Analyse mémoire Volatility",
                        (
                            "Plugins exécutés : "
                            + ", ".join(selected_plugins)
                        ),
                        file_path=memory_path,
                    )

                    clear_report()

                    status.success(
                        "Analyse mémoire terminée. "
                        "Les résultats seront ajoutés au rapport PDF."
                    )

                if st.session_state.memory_outputs:

                    st.subheader(
                        "Résultats de l'analyse mémoire"
                    )

                    for plugin, output in (
                        st.session_state.memory_outputs.items()
                    ):

                        with st.expander(
                            plugin,
                            expanded=True,
                        ):

                            st.code(
                                str(output)[:30000]
                            )

                            st.download_button(
                                f"Télécharger {plugin}.txt",
                                str(output),
                                file_name=(
                                    f"{plugin.replace('.', '_')}.txt"
                                ),
                                key=f"download_memory_{plugin}",
                            )

        else:

            st.caption(
                "Chargez puis enregistrez une image mémoire "
                "pour activer les modules."
            )

        st.caption(
            "Les candidats C1 à C6 sont traités dans le module AES, "
            "et non dans la liste des plugins Volatility."
        )


# =========================================================
# PAGE 8 - DISK FORENSICS
# =========================================================

elif st.session_state.step == "Disk Forensics":

    st.title("💽 Disk Forensics — Analyse d'image disque")
    st.write(
        "Importez une copie d'image disque de laboratoire. "
        "L'original n'est pas modifié ; une copie de travail est conservée."
    )

    if not root:
        st.warning("Importez d'abord l'archive du TP dans Gestion des preuves.")
    else:
        disk_upload = st.file_uploader(
            "Charger une image disque (.E01, .raw, .dd, .img)",
            type=["e01", "raw", "dd", "img"],
            key="disk_image_upload",
        )

        if disk_upload is not None:
            st.caption(f"{disk_upload.name} — {disk_upload.size:,} octets")
            if st.button("Enregistrer l'image disque", type="primary"):
                disk_dir = root / "disk_images"
                disk_dir.mkdir(parents=True, exist_ok=True)
                disk_name = safe_upload_name(disk_upload.name)
                disk_destination = unique_destination(disk_dir, disk_name)

                try:
                    disk_digest, disk_size = copy_uploaded_file_and_hash(
                        disk_upload, disk_destination
                    )
                    st.session_state.disk_path = str(disk_destination)
                    st.session_state.disk_hash_info = {
                        "Fichier": disk_destination.name,
                        "Chemin": str(disk_destination),
                        "Taille (octets)": disk_size,
                        "SHA-256": disk_digest,
                        "Date de calcul": current_timestamp(),
                        "Méthode": "SHA-256",
                        "Vérification de référence": (
                            "Non effectuée — aucune empreinte indépendante fournie."
                        ),
                    }
                    st.session_state.disk_outputs = {}
                    st.session_state.inventory = None
                    st.session_state.hash_checks = None
                    record_custody(
                        "Ajout d'une image disque",
                        "Image disque copiée dans le dossier de travail ; SHA-256 calculé.",
                        file_path=disk_destination,
                        supplied_hash=disk_digest,
                    )
                    clear_report()
                    st.success("Image disque copiée et empreinte SHA-256 calculée.")
                except Exception as error:
                    st.error(f"Échec de l'importation de l'image disque : {error}")

        disk_path = st.session_state.disk_path
        if disk_path and Path(disk_path).is_file():
            st.subheader("Image disque sélectionnée")
            st.write(Path(disk_path).name)
            disk_info = st.session_state.disk_hash_info or {}
            if disk_info:
                st.code(disk_info.get("SHA-256", ""), language="text")
                st.caption(
                    "L'empreinte identifie la copie importée ; elle ne valide pas "
                    "son authenticité sans empreinte de référence indépendante."
                )

            if analyze_disk_image is None:
                st.warning(
                    "Le module d'analyse disque n'est pas encore installé dans le projet. "
                    "L'image est conservée et son empreinte est enregistrée ; "
                    "l'analyse technique sera activée après ajout de "
                    "modules/disk_analysis.py."
                )
            elif st.button("Analyser l'image disque", type="primary"):
                try:
                    with st.spinner("Analyse de l'image disque en cours..."):
                        disk_result = analyze_disk_image(disk_path)
                    st.session_state.disk_outputs = (
                        disk_result if isinstance(disk_result, dict)
                        else {"Résultats": disk_result}
                    )
                    st.session_state.analysis["Analyse disque"] = (
                        st.session_state.disk_outputs
                    )
                    record_custody(
                        "Analyse disque",
                        "Exécution du module d'analyse de l'image disque.",
                        file_path=disk_path,
                    )
                    clear_report()
                    st.success("Analyse disque terminée.")
                except Exception as error:
                    st.error(f"Erreur pendant l'analyse disque : {error}")

            if st.session_state.disk_outputs:
                st.subheader("Résultats de l'analyse disque")
                for result_name, result_value in st.session_state.disk_outputs.items():
                    with st.expander(str(result_name), expanded=True):
                        if isinstance(result_value, pd.DataFrame):
                            show_dataframe(result_value)
                        else:
                            st.code(str(result_value)[:30000])
        else:
            st.info("Chargez une image disque pour commencer son traitement.")

# =========================================================
# PAGE 9 - TIMELINE
# =========================================================

elif st.session_state.step == "Chronologie":

    st.title("◷ Chronologie des événements")

    if not root:

        st.warning("Importez d'abord une archive.")

    else:

        if st.button(
            "Construire la chronologie",
            type="primary",
        ):

            with st.spinner(
                "Construction de la chronologie..."
            ):

                st.session_state.timeline = build_timeline(root)

                record_custody(
                    "Construction de la chronologie",
                    (
                        "Construction de la chronologie à partir "
                        "des artefacts disponibles."
                    ),
                )

                clear_report()

        if st.session_state.timeline is not None:

            st.success(
                f"{len(st.session_state.timeline)} événements trouvés."
            )

            show_dataframe(
                pd.DataFrame(st.session_state.timeline)
            )

            st.caption(
                "Une corrélation temporelle ne prouve pas, "
                "à elle seule, un lien causal."
            )


# =========================================================
# PAGE 10 - PDF REPORT
# =========================================================

elif st.session_state.step == "Génération de rapport":

    st.title("📄 Génération de rapport")

    if not root:

        st.warning("Importez d'abord une archive.")

    else:

        st.write(
            "Le rapport rassemble les résultats disponibles "
            "dans cette session, y compris l'empreinte mémoire "
            "et le journal de conservation des preuves."
        )

        st.info(
            f"Opérations consignées dans la chaîne de conservation : "
            f"{len(st.session_state.custody_records)}"
        )

        if st.button(
            "Générer le rapport PDF",
            type="primary",
        ):

            with st.spinner("Génération du rapport PDF..."):

                try:

                    # Always rebuild inventory so that the memory
                    # image is included if it was added after the
                    # first inventory calculation.
                    st.session_state.inventory = build_inventory(root)

                    st.session_state.hash_checks = (
                        verify_reference_hashes(
                            root,
                            st.session_state.inventory,
                        )
                    )

                    if st.session_state.timeline is None:
                        st.session_state.timeline = build_timeline(root)
                        record_custody(
                            "Construction automatique de la chronologie",
                            "Chronologie construite pendant la préparation du rapport.",
                        )

                    # Refresh the memory hash before generating report.
                    if (
                        st.session_state.memory_path
                        and Path(st.session_state.memory_path).is_file()
                    ):
                        refresh_memory_hash()

                    report_analysis = dict(st.session_state.analysis)
                    if st.session_state.disk_outputs:
                        report_analysis["Analyse disque"] = st.session_state.disk_outputs
                    if st.session_state.disk_hash_info:
                        public_disk_hash = {
                            key: value
                            for key, value in st.session_state.disk_hash_info.items()
                            if not str(key).startswith("_")
                        }
                        report_analysis["Empreinte image disque"] = pd.DataFrame(
                            [public_disk_hash]
                        )

                    public_memory_hash = (
                        {
                            key: value
                            for key, value in st.session_state.memory_hash_info.items()
                            if not str(key).startswith("_")
                        }
                        if st.session_state.memory_hash_info
                        else None
                    )

                    st.session_state.report_bytes = generate_pdf_report(
                        inventory=st.session_state.inventory,
                        hash_checks=st.session_state.hash_checks or [],
                        analysis=report_analysis,
                        aes=st.session_state.aes or {},
                        timeline=st.session_state.timeline or [],
                        archive_name=st.session_state.archive_name or "TP",
                        memory_outputs=st.session_state.memory_outputs,
                        custody_records=st.session_state.custody_records,
                        memory_hash_info=public_memory_hash,
                    )

                    record_custody(
                        "Génération du rapport PDF",
                        (
                            "Rapport PDF généré avec succès. L'événement est "
                            "consigné après la création du document."
                        ),
                        invalidate_report=False,
                    )

                    st.success(
                        "Rapport PDF généré avec succès."
                    )

                except Exception as error:

                    st.session_state.report_bytes = None

                    st.error(
                        f"Erreur pendant la génération du rapport : {error}"
                    )

        if st.session_state.report_bytes:

            st.success(
                "Rapport PDF prêt au téléchargement."
            )

            st.download_button(
                "⬇ Télécharger le rapport PDF",
                st.session_state.report_bytes,
                "ForensicLab_Rapport.pdf",
                "application/pdf",
            )
