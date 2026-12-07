FORENSICLAB — VERSION AVEC MEMORY DUMP ANALYSIS
================================================

Conserve les modules originaux présents dans le ZIP fourni :
- Gestion des preuves
- Vérification d’intégrité SHA-256
- Analyse AES
- Analyse Navigateur
- Analyse Réseau (Wi-Fi et configuration routeur)
- Chronologie
- Génération de rapport PDF

Ajout :
- Bouton latéral « Memory Dump Analysis »
- Import d’images mémoire RAW, MEM, DMP et VMEM
- Analyse via Volatility 3 : windows.info, windows.pslist,
  windows.pstree, windows.netscan et windows.dlllist
- Affichage et téléchargement des résultats
- Inclusion des résultats mémoire dans le rapport PDF

INSTALLATION (Windows, PowerShell / terminal VS Code)
-----------------------------------------------------
1. Ouvrir ce dossier dans VS Code.
2. Installer les dépendances :
   py -m pip install -r requirements.txt
3. Lancer :
   py -m streamlit run app.py

Si le téléchargement de Volatility 3 échoue à cause du réseau,
les autres modules restent disponibles. Réessayer l’installation
quand la connexion à PyPI fonctionne :
   py -m pip install volatility3

UTILISATION
-----------
1. Dans « Gestion des preuves », importer le ZIP de laboratoire.
2. Ouvrir « Memory Dump Analysis » dans le menu latéral.
3. Charger une image mémoire acquise légalement et enregistrer-la.
4. Sélectionner les modules, puis cliquer « Lancer l’analyse mémoire ».
5. Ouvrir « Génération de rapport » et générer le PDF.

REMARQUES
---------
- L’application travaille sur les copies importées dans son dossier temporaire.
- Les résultats dépendent du type d’image mémoire et des symboles disponibles.
- Le premier lancement de Volatility peut nécessiter le téléchargement de symboles.
- L’analyse mémoire n’est pas garantie pour tous les formats/systèmes.
- Les résultats mémoire sont inclus dans le PDF (limite de 50 000 caractères
  par module pour éviter un rapport excessivement volumineux).
- Les résultats peuvent contenir des informations sensibles : protéger le PDF.
- Cette version a fait l’objet d’une vérification syntaxique des fichiers Python.
  L’exécution de Volatility sur un vrai dump doit être testée sur votre machine.
