
from pathlib import Path
import hashlib
import csv
import sqlite3

from datetime import datetime, timedelta, timezone

import pandas as pd


# =========================================================
# 1. INVENTAIRE DES FICHIERS
# =========================================================

def build_inventory(root):

    root = Path(root)
    rows = []

    for path in sorted(root.rglob("*")):

        if not path.is_file():
            continue

        try:
            sha256 = hashlib.sha256()

            with path.open("rb") as file:
                for chunk in iter(
                    lambda: file.read(1024 * 1024),
                    b""
                ):
                    sha256.update(chunk)

            rows.append({
                "Fichier": str(
                    path.relative_to(root)
                ).replace("\\", "/"),

                "Taille (octets)": path.stat().st_size,

                "SHA-256": sha256.hexdigest()
            })

        except OSError as error:

            rows.append({
                "Fichier": str(
                    path.relative_to(root)
                ).replace("\\", "/"),

                "Taille (octets)": None,

                "SHA-256": f"ERREUR: {error}"
            })

    return rows


# =========================================================
# 2. VERIFICATION DE L'INTEGRITE SHA-256
# =========================================================

def verify_reference_hashes(root, inventory):

    root = Path(root)

    found = {
        row["Fichier"].lower(): row["SHA-256"].lower()
        for row in inventory
        if row.get("SHA-256")
        and not row["SHA-256"].startswith("ERREUR:")
    }

    results = []

    reference_names = {
        "evidence_hashes.csv",
        "evidence_hashesn.csv"
    }

    for path in root.rglob("*"):

        if not path.is_file():
            continue

        if path.name.lower() not in reference_names:
            continue

        try:
            with path.open(
                "r",
                encoding="utf-8-sig",
                errors="replace",
                newline=""
            ) as file:

                sample = file.read(2048)
                file.seek(0)

                if sample.strip():
                    try:
                        dialect = csv.Sniffer().sniff(
                            sample,
                            delimiters=",;\t"
                        )
                    except csv.Error:
                        dialect = csv.excel
                else:
                    dialect = csv.excel

                reader = csv.reader(file, dialect)

                for row in reader:

                    cells = [
                        cell.strip()
                        for cell in row
                    ]

                    if len(cells) < 2:
                        continue

                    digest = next(
                        (
                            cell
                            for cell in cells
                            if len(cell) == 64
                            and all(
                                char in "0123456789abcdefABCDEF"
                                for char in cell
                            )
                        ),
                        None
                    )

                    path_value = next(
                        (
                            cell
                            for cell in cells
                            if "/" in cell or "\\" in cell
                        ),
                        None
                    )

                    if not digest or not path_value:
                        continue

                    relative_path = path_value.replace(
                        "\\", "/"
                    ).strip()

                    relative_lower = relative_path.lower()

                    if "evidence/" in relative_lower:

                        relative_path = (
                            "evidence/"
                            + relative_lower.split(
                                "evidence/",
                                1
                            )[1]
                        )

                    elif not relative_lower.startswith("evidence/"):

                        relative_path = Path(
                            relative_path
                        ).name

                    relative_path = relative_path.lower()

                    actual_hash = found.get(relative_path)

                    if actual_hash == digest.lower():
                        status = "Conforme"

                    elif actual_hash:
                        status = "Différent"

                    else:
                        status = "Absent"

                    results.append({

                        "Fichier": relative_path,

                        "Résultat": status,

                        "SHA-256 référence": digest.lower(),

                        "SHA-256 calculé": (
                            actual_hash or "—"
                        )
                    })

        except Exception as error:

            results.append({

                "Fichier": path.name,

                "Résultat": f"Lecture impossible: {error}"

            })

    unique_results = {}

    for row in results:

        key = (
            row.get("Fichier"),
            row.get("SHA-256 référence")
        )

        unique_results[key] = row

    return list(unique_results.values())


# =========================================================
# 3. LECTURE DES FICHIERS TEXTE
# =========================================================

def _read_text(path):

    return Path(path).read_text(
        encoding="utf-8",
        errors="replace"
    ).splitlines()


# =========================================================
# 4. COMPARAISON DES CONFIGURATIONS ROUTEUR
# =========================================================

def compare_router_configs(reference, observed):

    reference_lines = _read_text(reference)
    observed_lines = _read_text(observed)

    def normalize(lines):

        return [
            line.strip()
            for line in lines
            if line.strip()
            and not line.strip().startswith(("#", "!"))
        ]

    reference_lines = normalize(reference_lines)
    observed_lines = normalize(observed_lines)

    from collections import Counter

    reference_counter = Counter(reference_lines)
    observed_counter = Counter(observed_lines)

    rows = []

    all_lines = sorted(
        set(reference_counter)
        | set(observed_counter)
    )

    for line in all_lines:

        reference_count = reference_counter[line]
        observed_count = observed_counter[line]

        if reference_count == observed_count:
            continue

        if reference_count == 0:
            finding = "Ajouté"

        elif observed_count == 0:
            finding = "Supprimé"

        else:
            finding = "Occurrence différente"

        rows.append({

            "Élément": line,

            "Référence": reference_count,

            "Observé": observed_count,

            "Constat": finding

        })

    return pd.DataFrame(
        rows,
        columns=[
            "Élément",
            "Référence",
            "Observé",
            "Constat"
        ]
    )


# =========================================================
# 5. ANALYSE DES EVENEMENTS WI-FI
# =========================================================

def analyze_wifi_csv(path):

    path = Path(path)

    if not path.is_file():
        return pd.DataFrame()

    df = pd.read_csv(path)

    return df


# =========================================================
# 6. CONVERSION DES DATES CHROME
# =========================================================

def _chrome_time(value):

    try:

        number = int(value)

        if number <= 0:
            return None

        date = (
            datetime(
                1601,
                1,
                1,
                tzinfo=timezone.utc
            )
            + timedelta(microseconds=number)
        )

        return date.isoformat()

    except (ValueError, TypeError, OverflowError):

        return None


# =========================================================
# 7. LECTURE SQLITE EN MODE LECTURE SEULE
# =========================================================

def _sqlite_readonly(path, query):

    uri = Path(path).resolve().as_uri() + "?mode=ro"

    connection = sqlite3.connect(
        uri,
        uri=True
    )

    try:

        return pd.read_sql_query(
            query,
            connection
        )

    finally:

        connection.close()


# =========================================================
# 8. ANALYSE DES ARTEFACTS NAVIGATEUR
# =========================================================

def analyze_browser_artifacts(root):

    root = Path(root)

    histories = list(root.rglob("History"))
    login_files = list(root.rglob("Login Data"))

    history_df = pd.DataFrame()
    metadata_df = pd.DataFrame()

    # -----------------------------------------------------
    # Historique de navigation
    # -----------------------------------------------------

    if histories:

        try:

            history_df = _sqlite_readonly(
                histories[0],

                """
                SELECT
                    url,
                    title,
                    visit_count,
                    last_visit_time
                FROM urls
                """
            )

            if "last_visit_time" in history_df.columns:

                history_df["Date/heure UTC"] = (
                    history_df["last_visit_time"].apply(
                        _chrome_time
                    )
                )

                history_df = history_df.drop(
                    columns=["last_visit_time"]
                )

        except Exception as error:

            history_df = pd.DataFrame([
                {
                    "Erreur": str(error)
                }
            ])

    else:

        history_df = pd.DataFrame([
            {
                "Information":
                "Fichier History introuvable"
            }
        ])

    # -----------------------------------------------------
    # Métadonnées des identifiants enregistrés
    # Les mots de passe ne sont jamais récupérés.
    # -----------------------------------------------------

    if login_files:

        try:

            columns_df = _sqlite_readonly(
                login_files[0],
                "PRAGMA table_info(logins)"
            )

            available_columns = set(
                columns_df["name"].astype(str).tolist()
            )

            selected_columns = [
                "origin_url",
                "date_created",
                "times_used"
            ]

            # Nom d'utilisateur, si disponible
            if "username_value" in available_columns:

                selected_columns.append(
                    "username_value"
                )

            # Indicateur de présence uniquement.
            # La valeur du mot de passe n'est pas extraite.
            if "password_value" in available_columns:

                selected_columns.append(
                    """
                    CASE
                        WHEN password_value IS NOT NULL
                        AND length(password_value) > 0
                        THEN 'Oui'
                        ELSE 'Non'
                    END AS Mot_de_passe_enregistré
                    """
                )

            else:

                selected_columns.append(
                    "'Indisponible' AS Mot_de_passe_enregistré"
                )

            query = (
                "SELECT "
                + ", ".join(selected_columns)
                + " FROM logins"
            )

            metadata_df = _sqlite_readonly(
                login_files[0],
                query
            )

            if "date_created" in metadata_df.columns:

                metadata_df["Date/heure UTC"] = (
                    metadata_df["date_created"].apply(
                        _chrome_time
                    )
                )

                metadata_df = metadata_df.drop(
                    columns=["date_created"]
                )

        except Exception as error:

            metadata_df = pd.DataFrame([
                {
                    "Erreur": str(error)
                }
            ])

    else:

        metadata_df = pd.DataFrame([
            {
                "Information":
                "Fichier Login Data introuvable"
            }
        ])

    return history_df, metadata_df


# =========================================================
# 9. CONSTRUCTION DE LA CHRONOLOGIE
# =========================================================

def build_timeline(root):

    root = Path(root)

    events = []

    # -----------------------------------------------------
    # Evénements Wi-Fi
    # -----------------------------------------------------

    wifi_files = list(root.rglob("wifi_events.csv"))

    for path in wifi_files:

        try:

            df = pd.read_csv(path)

            for _, row in df.iterrows():

                timestamp = row.get(
                    "timestamp",
                    row.get(
                        "datetime",
                        row.get("time", "")
                    )
                )

                event = row.get(
                    "event",
                    row.get(
                        "Event",
                        "Événement Wi-Fi"
                    )
                )

                events.append({

                    "Date/heure UTC": str(timestamp),

                    "Source": "Wi-Fi",

                    "Événement": str(event)

                })

        except Exception:
            continue

    # -----------------------------------------------------
    # Evénements navigateur
    # -----------------------------------------------------

    history_df, metadata_df = analyze_browser_artifacts(root)

    if (
        not history_df.empty
        and "Date/heure UTC" in history_df.columns
    ):

        for _, row in history_df.iterrows():

            events.append({

                "Date/heure UTC": row.get(
                    "Date/heure UTC"
                ),

                "Source": "Navigateur",

                "Événement": "Visite URL"

            })

    if (
        not metadata_df.empty
        and "Date/heure UTC" in metadata_df.columns
    ):

        for _, row in metadata_df.iterrows():

            events.append({

                "Date/heure UTC": row.get(
                    "Date/heure UTC"
                ),

                "Source": "Navigateur",

                "Événement":
                "Métadonnée d'identifiant enregistrée"

            })

    # -----------------------------------------------------
    # Tri chronologique
    # -----------------------------------------------------

    def sort_key(event):

        try:

            return pd.to_datetime(
                event.get("Date/heure UTC"),
                utc=True
            )

        except Exception:

            return pd.Timestamp.max.tz_localize("UTC")

    events.sort(key=sort_key)

    return events
