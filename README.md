# 🛡️ ForensicLab

### 🔍 Plateforme d'investigation numérique et d'analyse forensique

\<p align="center">   \<img src="[https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white](https://img.shields.io/badge/Python-3776AB?style=for-the-badge\&logo=python\&logoColor=white)" />   \<img src="[https://img.shields.io/badge/Streamlit-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white](https://img.shields.io/badge/Streamlit-FF4B4B?style=for-the-badge\&logo=streamlit\&logoColor=white)" />   \<img src="[https://img.shields.io/badge/Pandas-150458?style=for-the-badge&logo=pandas&logoColor=white](https://img.shields.io/badge/Pandas-150458?style=for-the-badge\&logo=pandas\&logoColor=white)" />   \<img src="[https://img.shields.io/badge/Volatility_3-34495E?style=for-the-badge](https://img.shields.io/badge/Volatility_3-34495E?style=for-the-badge)" />   \<img src="[https://img.shields.io/badge/Git_LFS-](https://img.shields.io/badge/Git_LFS-) orange?style=for-the-badge&logo=git&logoColor=white" /> \</p>

---

## 🎯 1. Présentation du projet

**ForensicLab** est une application développée dans le cadre d'un travail pratique en cybersécurité et en investigation numérique.

Son objectif est de centraliser plusieurs opérations d'analyse forensique dans une interface unique, moderne et intuitive.

L'application facilite la gestion des preuves numériques, la vérification de leur intégrité, l'analyse des artefacts et la génération de rapports techniques.

## 🖥️ 2. Présentation de l'application

ForensicLab est développée en **Python** avec le framework **Streamlit**.

Elle regroupe plusieurs modules spécialisés permettant d'examiner différents types de preuves numériques.

L'interface propose un environnement organisé autour de plusieurs fonctionnalités complémentaires :

- 📁 Gestion et inventaire des preuves.
- 🔐 Vérification de l'intégrité cryptographique.
- 🧩 Analyse des données liées au chiffrement AES.
- 🌐 Analyse des artefacts du navigateur.
- 📡 Analyse des informations réseau.
- 🧠 Analyse des images mémoire.
- 💽 Analyse des images disque.
- 🕒 Construction d'une chronologie.
- 📄 Génération de rapports PDF.

## 🛠️ 3. Technologies et bibliothèques utilisées

| Technologie     | Utilisation                      |
| --------------- | -------------------------------- |
| 🐍 Python       | Développement principal          |
| 🎨 Streamlit    | Interface utilisateur            |
| 🐼 Pandas       | Traitement des données           |
| 🔑 hashlib      | Calcul des empreintes SHA-256    |
| 🔒 cryptography | Opérations cryptographiques AES  |
| 🧠 Volatility 3 | Analyse mémoire                  |
| 💽 PyTSK3       | Analyse des systèmes de fichiers |
| 📄 ReportLab    | Génération des rapports PDF      |
| 📦 zipfile      | Gestion des archives ZIP         |
| 📂 pathlib      | Gestion des fichiers et chemins  |
| 🗃️ Git LFS     | Gestion des fichiers volumineux  |

## ⚙️ 4. Fonctionnalités de l'application

### 📊 4.1. Dashboard

Le Dashboard constitue la page principale de l'application.

Il fournit une vue synthétique de l'environnement d'investigation et permet de consulter les principales informations relatives aux preuves et aux analyses.

### 📁 4.2. Gestion des preuves

Cette section permet d'importer et d'organiser les éléments nécessaires à l'investigation.

Fonctionnalités :

- Importation de fichiers et d'archives.
- Organisation des éléments de preuve.
- Construction d'un inventaire.
- Consultation des informations générales.
- Préparation des données pour les analyses.

### 🔐 4.3. Vérification d'intégrité

Ce module permet de vérifier l'intégrité des preuves numériques à l'aide des empreintes cryptographiques.

Opérations :

- Calcul des empreintes SHA-256.
- Comparaison avec les empreintes de référence.
- Identification des correspondances et différences.
- Présentation de l'état de vérification.

### 🧩 4.4. Analyse AES

Cette fonctionnalité est consacrée à l'examen des éléments liés au chiffrement AES.

Elle permet notamment :

- L'examen des paramètres cryptographiques disponibles.
- L'analyse des informations relatives au chiffrement.
- La vérification des données de référence.
- La présentation des résultats d'analyse.

### 🌐 4.5. Analyse Navigateur

Ce module examine les artefacts de navigation Web présents dans les éléments de preuve.

Il peut porter sur :

- L'historique de navigation.
- Les URL consultées.
- Les informations de connexion disponibles.
- Les métadonnées associées aux artefacts du navigateur.

### 📡 4.6. Analyse Réseau

Cette section permet d'examiner les informations relatives à l'environnement réseau.

Elle comprend :

- L'analyse des événements Wi-Fi.
- L'examen des configurations du routeur.
- La comparaison de configurations.
- L'identification de paramètres réseau.
- La présentation des informations détectées.

### 🧠 4.7. Memory Dump Analysis

Ce module utilise **Volatility 3** pour examiner les images mémoire compatibles.

Il permet d'exécuter différents plugins, notamment :

- `windows.info`
- `windows.pslist`
- `windows.pstree`
- `windows.netscan`
- `windows.dlllist`

Ces opérations permettent d'examiner différents aspects du système représenté dans le dump mémoire.

### 💽 4.8. Analyse Disque

Cette fonctionnalité permet d'examiner les images disque compatibles à l'aide de PyTSK3.

Elle comprend notamment :

- L'examen des informations générales de l'image.
- L'identification du système de fichiers pris en charge.
- Le parcours des répertoires et des entrées.
- La consultation des informations des fichiers.
- La recherche des entrées supprimées lorsque cela est pris en charge.

### 🕒 4.9. Chronologie

La section Chronologie permet de regrouper les événements disponibles dans les différentes analyses.

Elle facilite leur consultation et leur organisation temporelle afin de mieux comprendre leur succession.

### 📄 4.10. Génération de rapport

L'application permet de produire un rapport d'investigation au format PDF.

Le rapport peut regrouper :

- 📌 Synthèse de l'investigation.
- 📁 Inventaire des preuves.
- 🔐 Vérification SHA-256.
- 🧩 Analyse AES.
- 🌐 Artefacts du navigateur.
- 📡 Informations réseau.
- 🧠 Analyse mémoire.
- 💽 Analyse disque.
- 🕒 Chronologie des événements.
- 🔗 Chaîne de conservation.
- ✅ Conclusions et limites de l'analyse.

## 🔄 5. Méthodologie générale

Le fonctionnement global de ForensicLab repose sur les étapes suivantes :

1. 📥 Importation des éléments de preuve.
2. 📂 Organisation et inventaire des fichiers.
3. 🔐 Vérification de l'intégrité.
4. 🔍 Exécution des analyses adaptées au type de preuve.
5. 📊 Consultation et organisation des résultats.
6. 📄 Génération du rapport PDF.

## ⚠️ 6. Précautions et limites

ForensicLab est un projet académique destiné à l'apprentissage et à la mise en pratique des techniques d'investigation numérique.

La validité des résultats dépend notamment de la qualité des éléments de preuve, de leur compatibilité avec les outils utilisés et de la disponibilité des données nécessaires à chaque analyse.

Les fichiers originaux doivent être conservés et les analyses doivent être réalisées sur des copies de travail lorsque cela est nécessaire.

Les données personnelles et les informations sensibles doivent être protégées pendant toute la procédure.

## 🏁 7. Conclusion

ForensicLab propose un environnement centralisé permettant de regrouper plusieurs opérations essentielles de l'investigation numérique.

Ce projet met en pratique différentes notions de cybersécurité, de cryptographie, d'analyse mémoire, d'analyse disque et de traitement des artefacts numériques.

Il facilite également la présentation et la documentation des opérations réalisées grâce à la génération de rapports PDF.

---

\<p align="center">
&#x20; \<b>🛡️ FORENSICLAB — Digital Forensics & Cybersecurity\</b>
\</p>
