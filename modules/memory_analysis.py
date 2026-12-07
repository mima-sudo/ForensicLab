from pathlib import Path
import shutil
import subprocess
import sys
import sysconfig
import threading


# =========================================================
# VOLATILITY 3 - PLUGINS WINDOWS AUTORISES
# =========================================================

VOLATILITY_PLUGINS = {
    "windows.info": "Informations générales sur le système",
    "windows.pslist": "Liste des processus",
    "windows.pstree": "Arbre des processus",
    "windows.netscan": "Connexions réseau observées",
    "windows.dlllist": "Bibliothèques chargées par les processus",
    "windows.handles": "Handles ouverts par les processus",
    "windows.filescan": "Recherche des objets fichiers en mémoire",
}

_VOLATILITY_LOCK = threading.Lock()


def find_volatility():
    """
    Recherche Volatility 3 sur Windows et Ubuntu/Linux.
    """
    executable = shutil.which("vol")
    if executable:
        return executable

    scripts_dir = Path(sysconfig.get_path("scripts"))

    candidates = [
        scripts_dir / "vol.exe",
        scripts_dir / "vol",
        scripts_dir / "vol.py",
    ]

    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)

    return None


def volatility_available():
    return find_volatility() is not None


def build_volatility_command(executable, memory_path, plugin):
    """
    Construit une commande compatible avec Volatility 3.
    """
    if Path(executable).suffix.lower() == ".py":
        launcher = [sys.executable, executable]
    else:
        launcher = [executable]

    return launcher + [
        "--parallelism",
        "off",
        "-f",
        str(memory_path),
        plugin,
    ]


def run_volatility_plugin(memory_path, plugin, timeout=1800):
    """
    Exécute un plugin Volatility 3 autorisé.
    Le fichier mémoire source n'est jamais modifié.
    """

    if plugin not in VOLATILITY_PLUGINS:
        raise ValueError("Module Volatility non autorisé.")

    path = Path(memory_path).expanduser().resolve()

    if not path.is_file():
        raise FileNotFoundError(
            f"Image mémoire introuvable : {path}"
        )

    if path.stat().st_size == 0:
        raise ValueError("Le fichier mémoire est vide.")

    executable = find_volatility()

    if not executable:
        return (
            "Volatility 3 est introuvable. "
            "Vérifiez son installation."
        )

    command = build_volatility_command(
        executable,
        path,
        plugin
    )

    with _VOLATILITY_LOCK:
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
                check=False,
            )

        except subprocess.TimeoutExpired:
            return (
                f"Temps limite dépassé ({timeout} secondes). "
                "L'analyse n'a pas pu se terminer."
            )

        except OSError as error:
            return (
                "Erreur lors du lancement de Volatility : "
                + str(error)
            )

    stdout = result.stdout or ""
    stderr = result.stderr or ""

    output_parts = []

    if stdout.strip():
        output_parts.append(stdout.strip())

    if stderr.strip():
        output_parts.append(
            "Messages Volatility :\n" + stderr.strip()
        )

    output = "\n\n".join(output_parts)

    if result.returncode != 0:
        output = (
            f"Volatility a retourné le code "
            f"{result.returncode}.\n\n"
            + output
        )

    if not output.strip():
        output = "Aucune sortie produite par le plugin."

    return output.strip()
