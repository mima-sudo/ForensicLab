
from pathlib import Path
import hashlib
import importlib.util
from datetime import datetime, timezone


SUPPORTED_EXTENSIONS = {
    ".raw", ".dd", ".img", ".001"
}

TEXT_EXTENSIONS = {
    ".txt", ".csv", ".log", ".json", ".xml",
    ".ini", ".cfg", ".conf", ".md", ".html",
    ".htm", ".yaml", ".yml"
}

CHUNK_SIZE = 1024 * 1024
MAX_TEXT_PREVIEW = 256 * 1024
MAX_FILES = 10000
MAX_DEPTH = 30


# =========================================================
# 1. SHA-256
# =========================================================

def calculate_sha256(file_path, chunk_size=CHUNK_SIZE):
    digest = hashlib.sha256()

    with open(file_path, "rb") as file:
        while True:
            chunk = file.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)

    return digest.hexdigest()


# =========================================================
# 2. GENERAL IMAGE INFORMATION
# =========================================================

def get_image_info(file_path):
    path = Path(file_path).expanduser().resolve()

    if not path.is_file():
        raise FileNotFoundError(
            f"Image disque introuvable : {path}"
        )

    size = path.stat().st_size

    if size == 0:
        raise ValueError("L'image disque est vide.")

    return {
        "Nom du fichier": path.name,
        "Chemin": str(path),
        "Taille (octets)": size,
        "Taille (Go)": round(size / (1024 ** 3), 3),
        "SHA-256": calculate_sha256(path),
        "Extension": path.suffix.lower(),
    }


# =========================================================
# 3. PYTSK3 HELPERS
# =========================================================

def _decode_name(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")

    return str(value)


def _filesystem_type(value):
    labels = {
        1: "DETECT",
        2: "RAW",
        4: "SWAP",
        8: "FAT32",
        16: "NTFS",
        32: "FAT12",
        64: "FAT16",
        128: "EXT",
    }

    try:
        number = int(value)
    except (TypeError, ValueError):
        return str(value)

    return labels.get(number, f"Type TSK {number}")


def _format_timestamp(value):
    try:
        timestamp = int(value)

        if timestamp <= 0:
            return None

        return datetime.fromtimestamp(
            timestamp,
            tz=timezone.utc
        ).isoformat()

    except (
        ValueError,
        TypeError,
        OverflowError,
        OSError
    ):
        return None


def _read_file_preview(filesystem, inode, size):
    try:
        file_object = filesystem.open_meta(
            inode=int(inode)
        )

        amount = min(
            int(size),
            MAX_TEXT_PREVIEW
        )

        if amount <= 0:
            return ""

        data = file_object.read_random(
            0,
            amount
        )

        if not data:
            return ""

        return data.decode(
            "utf-8",
            errors="replace"
        )

    except Exception:
        return ""


def _entry_is_deleted(entry, pytsk3):
    """
    Check both directory-entry and metadata allocation flags.
    """

    deleted = False

    try:
        name_flags = int(entry.info.name.flags)

        unalloc_name = getattr(
            pytsk3,
            "TSK_FS_NAME_FLAG_UNALLOC",
            2
        )

        if name_flags & int(unalloc_name):
            deleted = True

    except Exception:
        pass

    try:
        meta = entry.info.meta

        if meta is not None:
            meta_flags = int(meta.flags)

            unalloc_meta = getattr(
                pytsk3,
                "TSK_FS_META_FLAG_UNALLOC",
                2
            )

            if meta_flags & int(unalloc_meta):
                deleted = True

    except Exception:
        pass

    return deleted


def _metadata_type(meta):
    try:
        return int(meta.type)
    except Exception:
        return -1


# =========================================================
# 4. FILESYSTEM CONTENT ANALYSIS
# =========================================================

def _analyze_filesystem_content(
    filesystem,
    pytsk3,
    partition_label,
    results
):

    files = []
    deleted_files = []
    text_previews = []
    diagnostics = []

    visited_directories = set()
    seen_entries = set()

    processed_entries = 0
    skipped_virtual_entries = 0

    directory_type = getattr(
        pytsk3,
        "TSK_FS_META_TYPE_DIR",
        2
    )

    regular_file_type = getattr(
        pytsk3,
        "TSK_FS_META_TYPE_REG",
        1
    )

    # TSK virtual metadata entries are intentionally excluded.
    allowed_types = {
        int(directory_type),
        int(regular_file_type),
    }

    def walk(directory, parent_path="/", depth=0):

        nonlocal processed_entries
        nonlocal skipped_virtual_entries

        if depth > MAX_DEPTH:
            diagnostics.append(
                f"Profondeur maximale atteinte : {parent_path}"
            )
            return

        for entry in directory:

            if processed_entries >= MAX_FILES:
                diagnostics.append(
                    f"Limite de {MAX_FILES} entrées atteinte."
                )
                return

            try:
                name = _decode_name(
                    entry.info.name.name
                )

                if name in ("", ".", ".."):
                    continue

                meta = entry.info.meta

                if meta is None:
                    continue

                meta_type = _metadata_type(meta)

                # Ignore virtual TSK entries such as $MBR,
                # $FAT1, $FAT2 and $OrphanFiles.
                if meta_type not in allowed_types:
                    skipped_virtual_entries += 1
                    continue

                inode = int(meta.addr)

                is_directory = (
                    meta_type == int(directory_type)
                )

                deleted = _entry_is_deleted(
                    entry,
                    pytsk3
                )

                relative_path = (
                    parent_path.rstrip("/")
                    + "/"
                    + name
                )

                # Deduplicate by path and inode.
                entry_key = (
                    relative_path,
                    inode
                )

                if entry_key in seen_entries:
                    continue

                seen_entries.add(entry_key)

                # Prevent recursive directory cycles.
                if is_directory:
                    if inode in visited_directories:
                        diagnostics.append(
                            f"Dossier déjà visité, ignoré : "
                            f"{relative_path}"
                        )
                        continue

                    visited_directories.add(inode)

                processed_entries += 1

                size = int(
                    getattr(meta, "size", 0) or 0
                )

                extension = Path(name).suffix.lower()

                row = {
                    "Partition": str(partition_label),
                    "Nom": name,
                    "Chemin": relative_path,
                    "Inode": inode,
                    "Type": (
                        "Dossier"
                        if is_directory
                        else "Fichier"
                    ),
                    "Taille (octets)": size,
                    "Supprimé": (
                        "Oui" if deleted else "Non"
                    ),
                    "Date modification UTC": _format_timestamp(
                        getattr(meta, "mtime", 0)
                    ),
                }

                files.append(row)

                if deleted:
                    deleted_files.append(row.copy())

                # Read text previews only from allocated files.
                if (
                    not is_directory
                    and not deleted
                    and meta_type == int(regular_file_type)
                    and extension in TEXT_EXTENSIONS
                    and size > 0
                ):

                    preview = _read_file_preview(
                        filesystem,
                        inode,
                        size
                    )

                    if preview:
                        text_previews.append({
                            "Partition": str(partition_label),
                            "Fichier": relative_path,
                            "Taille totale (octets)": size,
                            "Aperçu tronqué": (
                                size > MAX_TEXT_PREVIEW
                            ),
                            "Contenu": preview,
                        })

                # Recurse only into allocated directories.
                if is_directory and not deleted:

                    try:
                        child = filesystem.open_dir(
                            inode=inode
                        )

                        walk(
                            child,
                            relative_path,
                            depth + 1
                        )

                    except Exception as error:
                        diagnostics.append(
                            f"Impossible de lire le dossier "
                            f"{relative_path} : {error}"
                        )

            except Exception as error:
                diagnostics.append(
                    f"Entrée ignorée à cause d'une erreur : "
                    f"{error}"
                )

    # IMPORTANT:
    # Do not pass flags to open_dir().
    # The installed pytsk3 version does not accept that argument.
    # Its returned directory entries expose allocation flags.
    try:
        root = filesystem.open_dir(path="/")

        walk(root)

    except Exception as error:
        diagnostics.append(
            f"Impossible de lire le répertoire racine : {error}"
        )

    results["Fichiers"].extend(files)
    results["Fichiers supprimés"].extend(deleted_files)
    results["Contenus texte"].extend(text_previews)

    results["Statistiques"]["Entrées analysées"] += len(files)

    results["Statistiques"][
        "Fichiers supprimés détectés"
    ] += len(deleted_files)

    results["Statistiques"]["Dossiers"] += sum(
        1 for row in files
        if row["Type"] == "Dossier"
    )

    results["Statistiques"]["Fichiers"] += sum(
        1 for row in files
        if row["Type"] == "Fichier"
    )

    if skipped_virtual_entries:
        diagnostics.append(
            f"{skipped_virtual_entries} entrée(s) "
            f"virtuelle(s) TSK ignorée(s)."
        )

    if deleted_files:
        diagnostics.append(
            f"{len(deleted_files)} entrée(s) supprimée(s) "
            f"détectée(s). Leur contenu n'est pas "
            f"nécessairement récupérable."
        )
    else:
        diagnostics.append(
            "Aucune entrée supprimée détectée dans "
            "les répertoires parcourus."
        )

    results["Diagnostic"].extend(diagnostics)

    return len(files)


# =========================================================
# 5. FILESYSTEM IDENTIFICATION
# =========================================================

def _get_filesystem_details(
    pytsk3,
    image,
    offset,
    partition_label
):

    filesystem = pytsk3.FS_Info(
        image,
        offset=offset
    )

    raw_type = filesystem.info.ftype

    details = {
        "Partition": str(partition_label),
        "Type": _filesystem_type(raw_type),
        "Type numérique TSK": int(raw_type),
        "Taille bloc": int(
            filesystem.info.block_size
        ),
        "Nombre de blocs": int(
            filesystem.info.block_count
        ),
        "Offset (octets)": int(offset),
    }

    return filesystem, details


# =========================================================
# 6. EMPTY RESULT STRUCTURE
# =========================================================

def _empty_results(path):
    return {
        "Informations générales": get_image_info(path),
        "Partitions": [],
        "Systèmes de fichiers": [],
        "Fichiers": [],
        "Fichiers supprimés": [],
        "Contenus texte": [],
        "Statistiques": {
            "Entrées analysées": 0,
            "Fichiers": 0,
            "Dossiers": 0,
            "Fichiers supprimés détectés": 0,
            "Systèmes de fichiers analysés": 0,
        },
        "Diagnostic": [],
        "État de l'analyse": "Non terminée",
    }


# =========================================================
# 7. COMPLETE RAW IMAGE ANALYSIS
# =========================================================

def analyze_raw_image(file_path):

    path = Path(file_path).expanduser().resolve()

    if not path.is_file():
        raise FileNotFoundError(
            f"Image disque introuvable : {path}"
        )

    if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        raise ValueError(
            "Format non pris en charge par l'analyse RAW."
        )

    results = _empty_results(path)

    if importlib.util.find_spec("pytsk3") is None:
        results["Diagnostic"].append(
            "pytsk3 n'est pas installé. "
            "Seules les informations générales et SHA-256 "
            "ont été calculées."
        )
        results["État de l'analyse"] = (
            "Analyse limitée : pytsk3 absent"
        )
        return results

    try:
        import pytsk3

        image = pytsk3.Img_Info(str(path))

    except Exception as error:
        results["Diagnostic"].append(
            f"Impossible d'ouvrir l'image disque : {error}"
        )
        results["État de l'analyse"] = "Échec"
        return results

    filesystems_to_analyze = []

    # -----------------------------------------------------
    # STEP 1: Partition table
    # -----------------------------------------------------

    try:
        volume = pytsk3.Volume_Info(image)

        try:
            sector_size = int(volume.info.block_size)

            if sector_size <= 0:
                sector_size = 512

        except Exception:
            sector_size = 512

        for partition in volume:

            try:
                start_sector = int(partition.start)
                partition_length = int(partition.len)

                description = {
                    "Adresse": int(partition.addr),
                    "Début (secteurs)": start_sector,
                    "Longueur (secteurs)": partition_length,
                    "Description": str(partition.desc),
                    "Type": str(partition.flags),
                }

                results["Partitions"].append(
                    description
                )

                if partition_length <= 0:
                    continue

                offset = start_sector * sector_size

                filesystems_to_analyze.append((
                    offset,
                    str(partition.addr)
                ))

            except Exception as error:
                results["Diagnostic"].append(
                    f"Entrée de partition ignorée : {error}"
                )

    except Exception as error:
        results["Diagnostic"].append(
            "Lecture du tableau des partitions impossible : "
            + str(error)
        )

    # -----------------------------------------------------
    # STEP 2: Direct filesystem at offset zero
    # -----------------------------------------------------

    if not filesystems_to_analyze:
        filesystems_to_analyze.append((
            0,
            "Image entière (offset 0)"
        ))

        results["Diagnostic"].append(
            "Aucune table de partitions exploitable. "
            "Tentative d'identification directe à l'offset 0."
        )

    # -----------------------------------------------------
    # STEP 3: Open and analyze filesystems
    # -----------------------------------------------------

    successful_filesystems = 0

    for offset, partition_label in filesystems_to_analyze:

        try:
            filesystem, details = _get_filesystem_details(
                pytsk3,
                image,
                offset,
                partition_label
            )

            results["Systèmes de fichiers"].append(
                details
            )

            successful_filesystems += 1

            results["Statistiques"][
                "Systèmes de fichiers analysés"
            ] += 1

            results["Diagnostic"].append(
                f"Système de fichiers identifié : "
                f"{details['Type']} à l'offset {offset}."
            )

            _analyze_filesystem_content(
                filesystem,
                pytsk3,
                partition_label,
                results
            )

        except Exception as error:
            results["Diagnostic"].append(
                f"Analyse impossible à l'offset {offset} "
                f"({partition_label}) : {error}"
            )

    # -----------------------------------------------------
    # STEP 4: Final status
    # -----------------------------------------------------

    if successful_filesystems > 0:

        if results["Statistiques"]["Entrées analysées"] > 0:
            results["État de l'analyse"] = (
                "Analyse réussie"
            )
        else:
            results["État de l'analyse"] = (
                "Système de fichiers identifié"
            )

        results["Diagnostic"].append(
            "L'analyse porte sur les systèmes de fichiers "
            "reconnus et les entrées accessibles. "
            "La détection des entrées supprimées dépend "
            "des métadonnées encore présentes dans l'image."
        )

    elif results["Partitions"]:

        results["État de l'analyse"] = (
            "Partitions détectées"
        )

    else:

        results["État de l'analyse"] = (
            "Analyse technique échouée"
        )

        results["Diagnostic"].append(
            "Aucun système de fichiers n'a pu être analysé."
        )

    return results


# =========================================================
# 8. ENTRY POINT USED BY APP.PY
# =========================================================

def analyze_disk_image(file_path):

    path = Path(file_path).expanduser().resolve()

    if not path.is_file():
        raise FileNotFoundError(
            f"Image disque introuvable : {path}"
        )

    extension = path.suffix.lower()

    if extension == ".e01":

        results = _empty_results(path)

        results["Diagnostic"].append(
            "Le format E01 nécessite un moteur compatible "
            "avec Expert Witness Format. "
            "Aucune analyse technique E01 n'a été réalisée."
        )

        results["État de l'analyse"] = "Non exécutée"

        return results

    return analyze_raw_image(path)
