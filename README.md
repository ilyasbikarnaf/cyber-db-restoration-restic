# Projet 15 — Laboratoire de récupération après rançongiciel

```
pip install -r requirements.txt     # Flask + cryptography (restic doit être installé séparément)
python app.py                        # ou double-cliquez sur start.bat (Windows) / ./start.sh
```
Chrome s'ouvre une seule fois dans un onglet au démarrage du serveur (`NO_BROWSER=1` le désactive).
Relancer `python app.py` alors que le serveur tourne déjà n'ouvre pas de nouvel onglet.

* **Prendre un instantané** – un seul bouton. Chaque instantané a **70 % de chances d'être silencieusement corrompu** (l'application ne dit jamais lequel) : *testez-le* pour le découvrir.
* **Objectifs RTO / RPO** – modifiables (décimales autorisées, préréglages Strict / Équilibré / Souple). Le tableau de bord réévalue en direct les données à risque, le dernier temps de restauration, la perte de données et l'indisponibilité réelle.
* Chaque instantané peut être testé (`restic restore --verify` + `PRAGMA integrity_check`) un par un ou tous ensemble.
