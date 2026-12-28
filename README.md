# Camlite Premium (SHEYON CORP)

App served at https://cam.sheyoncorp.com. The server pulls `server.js` and `public/` from the `main` branch every 5 minutes, checks them, and restores the previous version if the app fails to start.

NVR alarm mail: `server.js` receives it on port 2525 (`MAIL_PORT`). Each site has its own secret address, shown in /admin. The port must be open in the server firewall.

Alerts: `engine/engine.py` runs as the `camlite-engine` service. It is installed by `camlite-engine-install.py`, not by the auto-update.


Motion alarms are checked for a person on the server (model in `ai/`); photos without one are not sent. The last 30 rejected photos are kept in `shots/filtered/`. `AI_MIN` (default 0.4) sets the threshold.
