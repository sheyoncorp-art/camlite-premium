# Camlite Premium (SHEYON CORP)

App served at https://cam.sheyoncorp.com. The server pulls `server.js` and `public/` from the `main` branch every 5 minutes, checks them, and restores the previous version if the app fails to start.

Alerts: `engine/engine.py` runs as the `camlite-engine` service. It is installed by `camlite-engine-install.py`, not by the auto-update.
