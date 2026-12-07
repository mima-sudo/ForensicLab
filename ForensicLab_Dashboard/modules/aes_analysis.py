
from pathlib import Path
import re
import pandas as pd


def _parse_fields(text):
    fields = {}

    for line in text.splitlines():
        line = line.strip()

        if not line or line.startswith("#"):
            continue

        if ":" in line:
            key, value = line.split(":", 1)
        elif "=" in line:
            key, value = line.split("=", 1)
        else:
            continue

        key = key.strip().lower().replace(" ", "_")
        fields[key] = value.strip()

    return fields


def _get_field(fields, *names):
    for name in names:
        value = fields.get(name.lower().replace(" ", "_"))
        if value:
            return value.strip()
    return ""


def _read_candidates(path):
    candidates = []

    pattern = re.compile(
        r"^\s*(C\d+)\s+"
        r"(?:0x[0-9a-fA-F]+\s+)?"
        r"(\d+)\s+"
        r"([0-9a-fA-F]+)\s*$",
        re.IGNORECASE
    )

    for line in path.read_text(
        encoding="utf-8",
        errors="replace"
    ).splitlines():

        line = line.strip()

        if not line or line.startswith("#"):
            continue

        match = pattern.match(line)

        if not match:
            continue

        label = match.group(1).upper()
        declared_size = int(match.group(2))
        hex_value = match.group(3)

        try:
            key = bytes.fromhex(hex_value)
        except ValueError:
            continue

        if len(key) != declared_size:
            continue

        candidates.append((label, key))

    return candidates


def analyze_aes_lab(root):

    root = Path(root)

    reference_files = list(root.rglob("aes_reference.txt"))
    candidate_files = list(root.rglob("candidates_export.txt"))

    if not reference_files:
        return {
            "Validation AES": pd.DataFrame([
                {
                    "Résultat":
                    "Fichier aes_reference.txt introuvable"
                }
            ])
        }

    try:
        from cryptography.hazmat.primitives.ciphers import (
            Cipher,
            algorithms,
            modes
        )

        from cryptography.hazmat.primitives.padding import PKCS7

    except ImportError:
        return {
            "Validation AES": pd.DataFrame([
                {
                    "Résultat":
                    "Dépendance cryptography absente"
                }
            ])
        }

    # Lecture des paramètres de référence
    reference_text = reference_files[0].read_text(
        encoding="utf-8",
        errors="replace"
    )

    fields = _parse_fields(reference_text)

    algorithm = _get_field(fields, "algorithm", "algorithme").upper()
    mode = _get_field(fields, "mode").upper()
    key_size = _get_field(fields, "key_size", "keysize")
    padding = _get_field(fields, "padding")
    iv_hex = _get_field(fields, "iv_hex", "iv")
    ciphertext_hex = _get_field(
        fields,
        "ciphertext_hex",
        "ciphertext"
    )
    expected_plaintext = _get_field(
        fields,
        "plaintext",
        "known_plaintext",
        "plain_text"
    )

    # Tableau des paramètres
    parameters = [
        {"Paramètre": "Algorithm", "Valeur": algorithm or "Absent"},
        {"Paramètre": "Mode", "Valeur": mode or "Absent"},
        {"Paramètre": "Key size", "Valeur": key_size or "Absent"},
        {"Paramètre": "Padding", "Valeur": padding or "Absent"},
        {
            "Paramètre": "IV",
            "Valeur": "Présent" if iv_hex else "Absent"
        },
        {
            "Paramètre": "Ciphertext",
            "Valeur": "Présent" if ciphertext_hex else "Absent"
        },
        {
            "Paramètre": "Plaintext de référence",
            "Valeur": "Présent" if expected_plaintext else "Absent"
        }
    ]

    result = {
        "Paramètres de validation": pd.DataFrame(parameters)
    }

    # Vérification des paramètres nécessaires
    if not all([
        algorithm == "AES",
        mode == "CBC",
        iv_hex,
        ciphertext_hex,
        expected_plaintext
    ]):
        result["Conclusion"] = pd.DataFrame([
            {
                "Résultat":
                "Paramètres incomplets ou non compatibles avec AES-CBC"
            }
        ])
        return result

    try:
        iv = bytes.fromhex(iv_hex)
        ciphertext = bytes.fromhex(ciphertext_hex)

        if len(iv) != 16:
            raise ValueError("IV invalide : 16 octets requis.")

        if not ciphertext or len(ciphertext) % 16 != 0:
            raise ValueError(
                "Ciphertext invalide : longueur incompatible avec AES-CBC."
            )

    except ValueError as error:
        result["Conclusion"] = pd.DataFrame([
            {"Résultat": str(error)}
        ])
        return result

    # Lecture des candidats
    if not candidate_files:
        result["Test des candidats"] = pd.DataFrame([
            {
                "Candidat": "—",
                "Résultat": "Fichier candidates_export.txt absent"
            }
        ])
        return result

    candidates = _read_candidates(candidate_files[0])

    if not candidates:
        result["Test des candidats"] = pd.DataFrame([
            {
                "Candidat": "—",
                "Résultat": "Aucun candidat exploitable"
            }
        ])
        return result

    candidate_rows = []
    matched_count = 0

    # Test de chaque candidat sans afficher sa valeur
    for label, key in candidates:

        status = "Non correspondant"

        try:
            if len(key) * 8 != 128:
                status = "Taille incompatible avec AES-128"
            else:
                decryptor = Cipher(
                    algorithms.AES(key),
                    modes.CBC(iv)
                ).decryptor()

                padded_plaintext = (
                    decryptor.update(ciphertext)
                    + decryptor.finalize()
                )

                unpadder = PKCS7(128).unpadder()

                plaintext = (
                    unpadder.update(padded_plaintext)
                    + unpadder.finalize()
                )

                decoded = plaintext.decode("utf-8", errors="strict")

                if decoded == expected_plaintext:
                    status = "Correspondance confirmée"
                    matched_count += 1

        except Exception:
            status = "Non correspondant"

        candidate_rows.append({
            "Candidat": label,
            "Résultat": status
        })

    result["Test des candidats"] = pd.DataFrame(candidate_rows)

    # Conclusion générale
    if matched_count == 1:
        conclusion = "Une correspondance confirmée"
    elif matched_count > 1:
        conclusion = "Plusieurs correspondances confirmées"
    else:
        conclusion = "Aucune correspondance confirmée"

    result["Conclusion"] = pd.DataFrame([
        {
            "Nombre de candidats analysés": len(candidates),
            "Correspondances confirmées": matched_count,
            "Résultat": conclusion
        }
    ])

    return result

