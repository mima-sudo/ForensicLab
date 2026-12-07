
from io import BytesIO
from datetime import datetime
from xml.sax.saxutils import escape
import re
import textwrap

import pandas as pd

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import (
    getSampleStyleSheet,
    ParagraphStyle,
)
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    LongTable,
    TableStyle,
    PageBreak,
)


# =========================================================
# THEME
# =========================================================

NAVY = colors.HexColor("#10243E")
DARK_BLUE = colors.HexColor("#173B63")
BLUE = colors.HexColor("#2377B8")
LIGHT_BLUE = colors.HexColor("#EAF2F9")
PALE = colors.HexColor("#F4F7FA")
GREY = colors.HexColor("#64748B")
DARK_GREY = colors.HexColor("#334155")
WHITE = colors.white
BORDER = colors.HexColor("#D6E0EA")
GREEN = colors.HexColor("#16845B")
RED = colors.HexColor("#B42318")


# =========================================================
# GENERAL HELPERS
# =========================================================

def safe_text(value, limit=5000):
    if value is None:
        return "Non disponible"

    try:
        missing = pd.isna(value)
        if isinstance(missing, bool) and missing:
            return "Non disponible"
    except (TypeError, ValueError):
        pass

    text = str(value).strip()

    if not text:
        return "Non disponible"

    return text[:limit]


def dataframe_from(value):
    if value is None:
        return pd.DataFrame()

    if isinstance(value, pd.DataFrame):
        return value.copy()

    if isinstance(value, dict):
        try:
            return pd.DataFrame([value])
        except Exception:
            return pd.DataFrame({"Résultat": [str(value)]})

    if isinstance(value, (list, tuple)):
        try:
            return pd.DataFrame(value)
        except Exception:
            return pd.DataFrame({"Résultat": [str(value)]})

    return pd.DataFrame({"Résultat": [str(value)]})


def is_sha256(value):
    compact = re.sub(r"\s+", "", str(value))
    return bool(re.fullmatch(r"[0-9a-fA-F]{64}", compact))


def clean_dataframe(dataframe):
    df = dataframe_from(dataframe)

    if df.empty:
        return df

    df = df.copy()

    for column in df.columns:
        column_name = str(column).lower()

        def clean_value(value):
            text = safe_text(value, 1000)

            # Normalize SHA-256 values without changing their content.
            if (
                any(key in column_name for key in (
                    "sha256",
                    "hash",
                    "empreinte",
                ))
                and is_sha256(text)
            ):
                return re.sub(r"\s+", "", text)

            return text

        df[column] = df[column].apply(clean_value)

    return df


def format_number(value):
    try:
        return f"{int(value):,}".replace(",", " ")
    except (TypeError, ValueError):
        return "0"


def add_section(story, title, subtitle=None, styles=None):
    story.append(Spacer(1, 5 * mm))

    story.append(
        Paragraph(
            escape(safe_text(title, 200)),
            styles["section"],
        )
    )

    if subtitle:
        story.append(
            Paragraph(
                escape(safe_text(subtitle, 500)),
                styles["muted"],
            )
        )

    story.append(Spacer(1, 3 * mm))


def add_subsection(story, title, styles):
    story.append(Spacer(1, 2 * mm))

    story.append(
        Paragraph(
            escape(safe_text(title, 200)),
            styles["subsection"],
        )
    )


# =========================================================
# TABLE GENERATOR
# =========================================================

def add_table(story, dataframe, styles, max_rows=100):
    df = clean_dataframe(dataframe)

    if df.empty:
        story.append(
            Paragraph(
                "Aucune donnée disponible pour cette section.",
                styles["muted"],
            )
        )
        return

    original_count = len(df)
    df = df.head(max_rows)

    column_count = len(df.columns)

    if column_count == 0:
        return

    available_width = A4[0] - 34 * mm

    # Detect columns containing hashes.
    hash_columns = []

    for index, column in enumerate(df.columns):
        column_name = str(column).lower()

        if any(key in column_name for key in (
            "sha256",
            "hash",
            "empreinte",
        )):
            hash_columns.append(index)

    # Also detect SHA-256 values even when the column
    # has a generic name such as "Valeur".
    for index in range(column_count):
        if index in hash_columns:
            continue

        sample = df.iloc[:, index].head(20)

        if any(is_sha256(value) for value in sample):
            hash_columns.append(index)

    # Calculate widths according to column content.
    if hash_columns:
        hash_total = available_width * 0.42
        normal_total = available_width - hash_total

        if len(hash_columns) == column_count:
            col_widths = [
                available_width / column_count
                for _ in range(column_count)
            ]
        else:
            hash_width = hash_total / len(hash_columns)
            normal_count = column_count - len(hash_columns)
            normal_width = normal_total / normal_count

            col_widths = [
                hash_width if i in hash_columns else normal_width
                for i in range(column_count)
            ]
    else:
        weights = []

        for column in df.columns:
            name = str(column).lower()

            if any(word in name for word in (
                "chemin",
                "path",
                "fichier",
                "file",
            )):
                weights.append(1.8)
            elif any(word in name for word in (
                "description",
                "contenu",
                "diagnostic",
                "résultat",
            )):
                weights.append(2.0)
            else:
                weights.append(1.0)

        total_weight = sum(weights)

        col_widths = [
            available_width * weight / total_weight
            for weight in weights
        ]

    # Header row.
    headers = []

    for column in df.columns:
        headers.append(
            Paragraph(
                escape(safe_text(column, 100)),
                styles["table_header"],
            )
        )

    rows = [headers]

    # Data rows.
    for _, row in df.iterrows():
        cells = []

        for index, value in enumerate(row.tolist()):
            cell_text = safe_text(value, 500)

            # Remove display spaces only from valid SHA-256 values.
            if index in hash_columns and is_sha256(cell_text):
                cell_text = re.sub(r"\s+", "", cell_text)

            escaped = escape(cell_text)
            escaped = escaped.replace("\n", "<br/>")

            if index in hash_columns and is_sha256(cell_text):
                cell_style = styles["hash_cell"]
                escaped = f"<nobr>{escaped}</nobr>"
            else:
                cell_style = styles["table_cell"]

            cells.append(
                Paragraph(
                    escaped,
                    cell_style,
                )
            )

        rows.append(cells)

    table = LongTable(
        rows,
        colWidths=col_widths,
        repeatRows=1,
        hAlign="LEFT",
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, PALE]),
    ]))

    story.append(table)

    if original_count > max_rows:
        story.append(Spacer(1, 2 * mm))

        story.append(
            Paragraph(
                f"Affichage limité à {max_rows} lignes sur "
                f"{original_count}.",
                styles["muted"],
            )
        )


# =========================================================
# TEXT RESULTS
# =========================================================

def add_text_result(story, value, styles, limit=12000):
    text = safe_text(value, limit + 1)

    if text == "Non disponible":
        story.append(
            Paragraph(
                "Aucun résultat disponible.",
                styles["muted"],
            )
        )
        return

    truncated = len(text) > limit

    if truncated:
        text = text[:limit]

    for line in text.splitlines():
        line = line.strip()

        if not line:
            continue

        # Wrap long lines for better PDF readability.
        parts = textwrap.wrap(
            line,
            width=150,
            break_long_words=True,
            break_on_hyphens=False,
        )

        if not parts:
            parts = [line]

        for part in parts:
            story.append(
                Paragraph(
                    escape(part),
                    styles["code_text"],
                )
            )

    if truncated:
        story.append(
            Paragraph(
                "Le résultat a été limité dans le rapport "
                "pour préserver sa lisibilité. "
                "Consulter les sorties détaillées dans l'application.",
                styles["muted"],
            )
        )


# =========================================================
# STYLES
# =========================================================

def create_styles():
    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="cover_title",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=31,
        leading=38,
        textColor=NAVY,
        alignment=TA_CENTER,
        spaceAfter=12,
    ))

    styles.add(ParagraphStyle(
        name="cover_subtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=12,
        leading=19,
        textColor=GREY,
        alignment=TA_CENTER,
    ))

    styles.add(ParagraphStyle(
        name="section",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=16,
        leading=21,
        textColor=NAVY,
        spaceBefore=8,
        spaceAfter=7,
    ))

    styles.add(ParagraphStyle(
        name="subsection",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=11,
        leading=15,
        textColor=DARK_BLUE,
        spaceBefore=7,
        spaceAfter=5,
    ))

    styles.add(ParagraphStyle(
        name="body_custom",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=9,
        leading=14,
        textColor=DARK_GREY,
        spaceAfter=6,
    ))

    styles.add(ParagraphStyle(
        name="muted",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8,
        leading=12,
        textColor=GREY,
    ))

    styles.add(ParagraphStyle(
        name="table_header",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=7,
        leading=9,
        textColor=WHITE,
        wordWrap="CJK",
    ))

    styles.add(ParagraphStyle(
        name="table_cell",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=7,
        leading=10,
        textColor=DARK_GREY,
        wordWrap="CJK",
    ))

    styles.add(ParagraphStyle(
        name="hash_cell",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=4.5,
        leading=7,
        textColor=DARK_GREY,
    ))

    styles.add(ParagraphStyle(
        name="code_text",
        parent=styles["Code"],
        fontName="Courier",
        fontSize=6.5,
        leading=9,
        textColor=DARK_GREY,
        leftIndent=5,
        rightIndent=5,
        spaceAfter=2,
        wordWrap="CJK",
    ))

    styles.add(ParagraphStyle(
        name="summary",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=10,
        leading=16,
        textColor=DARK_GREY,
    ))

    return styles


# =========================================================
# PAGE HEADER AND FOOTER
# =========================================================

def draw_page(canvas, document):
    canvas.saveState()

    width, height = A4

    if document.page > 1:
        canvas.setFillColor(NAVY)

        canvas.rect(
            0,
            height - 13 * mm,
            width,
            13 * mm,
            fill=1,
            stroke=0,
        )

        canvas.setFillColor(WHITE)
        canvas.setFont("Helvetica-Bold", 8)

        canvas.drawString(
            17 * mm,
            height - 8.5 * mm,
            "FORENSICLAB | RAPPORT D'INVESTIGATION",
        )

        canvas.setStrokeColor(BORDER)

        canvas.line(
            17 * mm,
            15 * mm,
            width - 17 * mm,
            15 * mm,
        )

        canvas.setFillColor(GREY)
        canvas.setFont("Helvetica", 8)

        canvas.drawString(
            17 * mm,
            9 * mm,
            "Document technique — Usage pédagogique",
        )

        canvas.drawRightString(
            width - 17 * mm,
            9 * mm,
            f"Page {document.page}",
        )

    canvas.restoreState()


# =========================================================
# STATISTICS
# =========================================================

def build_statistics(
    inventory,
    hash_checks,
    analysis,
    aes,
    timeline,
    memory_outputs,
    custody_records,
):
    inventory_df = dataframe_from(inventory)
    checks_df = dataframe_from(hash_checks)
    timeline_df = dataframe_from(timeline)

    total_files = len(inventory_df)

    conform = 0
    non_conform = 0

    if not checks_df.empty:
        result_column = None

        for column in checks_df.columns:
            if str(column).strip().lower() == "résultat":
                result_column = column
                break

        if result_column is not None:
            results = checks_df[result_column].astype(str).str.strip()

            conform = int(
                results.str.lower().eq("conforme").sum()
            )

            non_conform = len(results) - conform

    disk = analysis.get("Analyse disque", {})
    disk_files = 0
    deleted_files = 0

    if isinstance(disk, dict):
        disk_files = len(
            dataframe_from(disk.get("Fichiers"))
        )

        deleted_files = len(
            dataframe_from(disk.get("Fichiers supprimés"))
        )

    return {
        "Fichiers inventoriés": total_files,
        "Empreintes conformes": conform,
        "Empreintes non conformes ou non validées": non_conform,
        "Événements chronologiques": len(timeline_df),
        "Plugins mémoire exécutés": len(memory_outputs or {}),
        "Événements de conservation": len(custody_records or []),
        "Fichiers détectés sur le disque": disk_files,
        "Fichiers supprimés détectés": deleted_files,
        "Modules avec résultats": sum([
            bool(analysis),
            bool(aes),
            bool(memory_outputs),
            bool(disk),
            not timeline_df.empty,
        ]),
    }


# =========================================================
# MAIN PDF GENERATOR
# =========================================================

def generate_pdf_report(
    inventory,
    hash_checks,
    analysis,
    aes,
    timeline,
    archive_name,
    memory_outputs=None,
    custody_records=None,
    memory_hash_info=None,
):
    """
    Generate a professional PDF forensic report.

    Compatible with the existing app.py call.
    """

    memory_outputs = memory_outputs or {}
    custody_records = custody_records or []
    analysis = analysis or {}
    aes = aes or {}

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=17 * mm,
        leftMargin=17 * mm,
        topMargin=21 * mm,
        bottomMargin=21 * mm,
        title="ForensicLab - Rapport d'investigation",
        author="ForensicLab",
        subject="Digital Forensics Report",
    )

    styles = create_styles()
    story = []

    generated_at = datetime.now().astimezone().strftime(
        "%d/%m/%Y %H:%M:%S %Z"
    )

    statistics = build_statistics(
        inventory,
        hash_checks,
        analysis,
        aes,
        timeline,
        memory_outputs,
        custody_records,
    )

    archive_display = safe_text(archive_name, 300)

    # =====================================================
    # COVER PAGE
    # =====================================================

    story.append(Spacer(1, 35 * mm))

    story.append(
        Paragraph(
            "FORENSIC<span color='#2377B8'>LAB</span>",
            styles["cover_title"],
        )
    )

    story.append(
        Paragraph(
            "RAPPORT D'INVESTIGATION NUMÉRIQUE",
            styles["cover_subtitle"],
        )
    )

    story.append(Spacer(1, 14 * mm))

    cover_data = [
        [
            Paragraph("<b>Archive analysée</b>", styles["table_cell"]),
            Paragraph(escape(archive_display), styles["table_cell"]),
        ],
        [
            Paragraph("<b>Date de génération</b>", styles["table_cell"]),
            Paragraph(escape(generated_at), styles["table_cell"]),
        ],
        [
            Paragraph("<b>Type de document</b>", styles["table_cell"]),
            Paragraph("Rapport technique de laboratoire", styles["table_cell"]),
        ],
        [
            Paragraph("<b>Plateforme</b>", styles["table_cell"]),
            Paragraph("ForensicLab Digital Forensics", styles["table_cell"]),
        ],
    ]

    cover_table = Table(
        cover_data,
        colWidths=[48 * mm, 100 * mm],
    )

    cover_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), LIGHT_BLUE),
        ("BACKGROUND", (1, 0), (1, -1), PALE),
        ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 11),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 11),
    ]))

    story.append(cover_table)
    story.append(Spacer(1, 35 * mm))

    story.append(
        Paragraph(
            "Des preuves documentées, des analyses traçables "
            "et des conclusions fondées sur les éléments disponibles.",
            styles["cover_subtitle"],
        )
    )

    story.append(Spacer(1, 20 * mm))

    story.append(
        Paragraph(
            "CONFIDENTIALITÉ ET INTÉGRITÉ",
            styles["subsection"],
        )
    )

    story.append(
        Paragraph(
            "Ce document présente les résultats obtenus à partir "
            "des copies de travail importées dans ForensicLab. "
            "Les conclusions sont limitées aux éléments effectivement "
            "disponibles et analysés.",
            styles["body_custom"],
        )
    )

    story.append(PageBreak())

    # =====================================================
    # 1. EXECUTIVE SUMMARY
    # =====================================================

    add_section(
        story,
        "1. Synthèse exécutive",
        "Vue générale des opérations réalisées.",
        styles,
    )

    summary_text = (
        f"L'investigation porte sur l'archive "
        f"<b>{escape(archive_display)}</b>. "
        f"L'inventaire comporte "
        f"<b>{statistics['Fichiers inventoriés']}</b> fichier(s). "
        f"La vérification des empreintes de référence indique "
        f"<b>{statistics['Empreintes conformes']}</b> résultat(s) "
        f"conforme(s) et "
        f"<b>{statistics['Empreintes non conformes ou non validées']}</b> "
        f"résultat(s) non conforme(s) ou non validé(s). "
        f"La chronologie contient "
        f"<b>{statistics['Événements chronologiques']}</b> événement(s)."
    )

    story.append(
        Paragraph(
            summary_text,
            styles["summary"],
        )
    )

    story.append(Spacer(1, 5 * mm))

    stat_rows = [
        [
            Paragraph("Indicateur", styles["table_header"]),
            Paragraph("Résultat", styles["table_header"]),
        ],
    ]

    for name, value in statistics.items():
        stat_rows.append([
            Paragraph(escape(name), styles["table_cell"]),
            Paragraph(format_number(value), styles["table_cell"]),
        ])

    stats_table = Table(
        stat_rows,
        colWidths=[105 * mm, 43 * mm],
        repeatRows=1,
    )

    stats_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, PALE]),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))

    story.append(stats_table)

    # =====================================================
    # 2. INVENTORY
    # =====================================================

    add_section(
        story,
        "2. Inventaire des preuves",
        "Liste des fichiers présents dans le dossier de travail.",
        styles,
    )

    add_table(
        story,
        inventory,
        styles,
        max_rows=200,
    )

    # =====================================================
    # 3. HASH VERIFICATION
    # =====================================================

    add_section(
        story,
        "3. Vérification d'intégrité SHA-256",
        "Comparaison avec les empreintes de référence disponibles.",
        styles,
    )

    add_table(
        story,
        hash_checks,
        styles,
        max_rows=200,
    )

    story.append(
        Paragraph(
            "Limite : une empreinte SHA-256 calculée permet de "
            "contrôler l'identité d'un fichier entre deux mesures. "
            "Sans empreinte de référence indépendante, elle ne "
            "démontre pas à elle seule l'authenticité de la preuve.",
            styles["body_custom"],
        )
    )

    # =====================================================
    # 4. MEMORY HASH
    # =====================================================

    add_section(
        story,
        "4. Image mémoire et empreinte",
        "Informations relatives à l'image mémoire importée.",
        styles,
    )

    if isinstance(memory_hash_info, dict) and memory_hash_info:
        memory_public = {
            key: value
            for key, value in memory_hash_info.items()
            if not str(key).startswith("_")
        }

        add_table(
            story,
            pd.DataFrame([memory_public]),
            styles,
            max_rows=20,
        )
    elif memory_hash_info is not None:
        add_table(
            story,
            memory_hash_info,
            styles,
            max_rows=20,
        )
    else:
        story.append(
            Paragraph(
                "Aucune image mémoire enregistrée dans cette session.",
                styles["muted"],
            )
        )

    # =====================================================
    # 5. AES
    # =====================================================

    add_section(
        story,
        "5. Analyse cryptographique AES",
        "Résultats du module de validation AES du laboratoire.",
        styles,
    )

    if aes:
        for name, result in aes.items():
            add_subsection(story, name, styles)

            if isinstance(result, (pd.DataFrame, list, dict)):
                add_table(
                    story,
                    result,
                    styles,
                    max_rows=100,
                )
            else:
                add_text_result(
                    story,
                    result,
                    styles,
                )
    else:
        story.append(
            Paragraph(
                "Aucune analyse AES disponible.",
                styles["muted"],
            )
        )

    # =====================================================
    # 6. BROWSER AND NETWORK
    # =====================================================

    add_section(
        story,
        "6. Analyse navigateur et réseau",
        "Artefacts de navigation, connexions et configurations réseau.",
        styles,
    )

    browser_sections = [
        "Historique de navigation",
        "Métadonnées des connexions",
        "Comparaison routeur",
        "Événements Wi-Fi",
        "Diagnostic réseau",
    ]

    found_browser_section = False

    for name in browser_sections:
        if name in analysis:
            found_browser_section = True

            add_subsection(story, name, styles)

            add_table(
                story,
                analysis[name],
                styles,
                max_rows=150,
            )

    if not found_browser_section:
        story.append(
            Paragraph(
                "Aucun résultat navigateur ou réseau disponible.",
                styles["muted"],
            )
        )

    # =====================================================
    # 7. MEMORY ANALYSIS
    # =====================================================

    add_section(
        story,
        "7. Analyse de l'image mémoire",
        "Résultats des plugins Volatility exécutés.",
        styles,
    )

    if memory_outputs:
        for plugin, output in memory_outputs.items():
            add_subsection(story, plugin, styles)

            add_text_result(
                story,
                output,
                styles,
                limit=12000,
            )
    else:
        story.append(
            Paragraph(
                "Aucun plugin Volatility n'a été exécuté.",
                styles["muted"],
            )
        )

    story.append(
        Paragraph(
            "Limite : seuls les plugins dont les résultats sont "
            "présents dans cette session sont présentés. "
            "L'absence d'un résultat ne signifie pas nécessairement "
            "l'absence de l'élément recherché dans l'image mémoire.",
            styles["body_custom"],
        )
    )

    # =====================================================
    # 8. DISK ANALYSIS
    # =====================================================

    add_section(
        story,
        "8. Analyse de l'image disque",
        "Résultats de l'analyse du système de fichiers et des entrées détectées.",
        styles,
    )

    disk_result = analysis.get("Analyse disque")

    if isinstance(disk_result, dict) and disk_result:
        preferred_order = [
            "État de l'analyse",
            "Informations générales",
            "Statistiques",
            "Partitions",
            "Systèmes de fichiers",
            "Fichiers",
            "Fichiers supprimés",
            "Contenus texte",
            "Diagnostic",
        ]

        processed = set()

        for name in preferred_order:
            if name not in disk_result:
                continue

            processed.add(name)

            add_subsection(story, name, styles)

            value = disk_result[name]

            if isinstance(value, (pd.DataFrame, list, dict)):
                add_table(
                    story,
                    value,
                    styles,
                    max_rows=200,
                )
            else:
                add_text_result(
                    story,
                    value,
                    styles,
                    limit=12000,
                )

        for name, value in disk_result.items():
            if name in processed:
                continue

            add_subsection(story, name, styles)

            if isinstance(value, (pd.DataFrame, list, dict)):
                add_table(
                    story,
                    value,
                    styles,
                    max_rows=100,
                )
            else:
                add_text_result(
                    story,
                    value,
                    styles,
                )

    else:
        story.append(
            Paragraph(
                "Aucune analyse disque disponible.",
                styles["muted"],
            )
        )

    if "Empreinte image disque" in analysis:
        add_subsection(
            story,
            "Empreinte de l'image disque",
            styles,
        )

        add_table(
            story,
            analysis["Empreinte image disque"],
            styles,
            max_rows=10,
        )

    story.append(
        Paragraph(
            "Limite : les résultats obtenus sur une image de test "
            "synthétique valident le fonctionnement du module sur "
            "cette image, mais ne prouvent pas l'analyse de l'image "
            "disque originale du TP. La détection d'une entrée "
            "supprimée ne signifie pas que son contenu a été récupéré.",
            styles["body_custom"],
        )
    )

    # =====================================================
    # 9. TIMELINE
    # =====================================================

    add_section(
        story,
        "9. Chronologie des événements",
        "Événements extraits des artefacts disponibles.",
        styles,
    )

    add_table(
        story,
        timeline,
        styles,
        max_rows=300,
    )

    story.append(
        Paragraph(
            "Attention : une proximité temporelle entre plusieurs "
            "événements ne suffit pas à établir un lien causal. "
            "Les fuseaux horaires et les formats de dates doivent "
            "être vérifiés avant toute corrélation.",
            styles["body_custom"],
        )
    )

    story.append(
        Paragraph(
            "Les artefacts peuvent provenir de périodes différentes. "
            "Une chronologie commune ne signifie pas automatiquement "
            "que tous les événements appartiennent à une même session.",
            styles["body_custom"],
        )
    )

    # =====================================================
    # 10. CHAIN OF CUSTODY
    # =====================================================

    add_section(
        story,
        "10. Chaîne de conservation des preuves",
        "Journal des opérations enregistrées pendant la session.",
        styles,
    )

    custody_df = dataframe_from(custody_records)

    if not custody_df.empty:
        add_table(
            story,
            custody_df,
            styles,
            max_rows=300,
        )
    else:
        story.append(
            Paragraph(
                "Aucun événement de conservation enregistré.",
                styles["muted"],
            )
        )

    story.append(
        Paragraph(
            "Le nombre de fichiers extraits de l'archive peut différer "
            "du nombre total de fichiers inventoriés si des preuves "
            "ont été importées séparément. Ces imports doivent être "
            "identifiables dans le journal de conservation.",
            styles["body_custom"],
        )
    )

    # =====================================================
    # 11. CONCLUSIONS AND LIMITATIONS
    # =====================================================

    add_section(
        story,
        "11. Conclusions et limites",
        "Interprétation prudente des résultats.",
        styles,
    )

    conclusions = [
        (
            "Intégrité",
            "Les résultats SHA-256 doivent être interprétés "
            "en fonction de la disponibilité d'empreintes "
            "de référence indépendantes."
        ),
        (
            "Analyse mémoire",
            "Les sorties Volatility décrivent les structures "
            "et éléments observés dans l'image mémoire. "
            "Elles ne démontrent pas automatiquement une compromission."
        ),
        (
            "Analyse disque",
            "La détection de fichiers supprimés dépend du format "
            "de l'image, du système de fichiers et de l'état "
            "des métadonnées encore disponibles. "
            "La détection ne garantit pas la récupération du contenu."
        ),
        (
            "Analyse réseau",
            "Une modification de configuration ou la présence "
            "d'une connexion doit être examinée dans son contexte "
            "avant toute conclusion."
        ),
        (
            "Chronologie",
            "Les différences de fuseaux horaires et de formats "
            "de dates peuvent limiter la corrélation temporelle."
        ),
        (
            "Périodes des preuves",
            "Les artefacts issus de périodes différentes ne doivent "
            "pas être considérés comme appartenant à une même session "
            "sans éléments complémentaires."
        ),
        (
            "Portée",
            "Les conclusions de ce rapport concernent uniquement "
            "les fichiers et résultats disponibles pendant "
            "cette session d'analyse."
        ),
    ]

    for heading, content in conclusions:
        story.append(
            Paragraph(
                f"<b>{escape(heading)} :</b> {escape(content)}",
                styles["body_custom"],
            )
        )

    story.append(Spacer(1, 8 * mm))

    story.append(
        Paragraph(
            "FIN DU RAPPORT",
            ParagraphStyle(
                name="end_report",
                parent=styles["cover_subtitle"],
                fontName="Helvetica-Bold",
                textColor=NAVY,
                fontSize=10,
            ),
        )
    )

    # =====================================================
    # BUILD PDF
    # =====================================================

    document.build(
        story,
        onFirstPage=draw_page,
        onLaterPages=draw_page,
    )

    buffer.seek(0)

    return buffer.getvalue()
