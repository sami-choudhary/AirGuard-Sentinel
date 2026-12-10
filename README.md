# AIRGUARD SENTINEL — GUI (Desktop App)

A desktop GUI for rogue Wi-Fi / Evil-Twin detection with admin login,
trusted-AP registration, live scanning, deterministic risk scoring, and an
incident/response workflow with full audit logging.

## What this does NOT do

It does not send any wireless attack traffic (no deauthentication, no packet
injection, no jamming). When you confirm an AP as rogue, the tool logs the
decision and your justification, then records an audit-only simulated
deauthentication response. No wireless frames are transmitted. Keeping the
active response separate, manual, and logged is what makes this safe to run
outside a fully isolated lab, and it is also simply good practice — real
enterprise WIDS products work the same way.

## Requirements

- Linux machine (Kali, Ubuntu, Raspberry Pi OS, etc.)
- Python 3.9+
- `python3-tk` (Tkinter — usually preinstalled; on Debian/Ubuntu: `sudo apt install python3-tk`)
- A wireless adapter that supports monitor mode (you have one: `wlx90de80fae2c7`)
- Root privileges to run the scanner (packet capture needs it)

## Setup

```bash
# 1. Install Python dependency
pip install -r requirements.txt

# 2. Put the adapter into monitor mode (kills conflicting processes)
sudo airmon-ng check kill
sudo airmon-ng start wlx90de80fae2c7
# This typically creates an interface like "wlx90de80fae2c7mon" — note the exact name:
iw dev

# 3. Run the GUI as root (needed for live packet capture)
sudo python3 airguard_sentinel_gui.py
```

If `scapy` isn't installed, the app still launches and runs in **simulation
mode** (feeds a trusted AP + a fake Evil Twin) so you can demo the GUI, scoring,
and incident workflow without hardware.

## First login

- Username: `admin`
- Password: `admin123`

Change this immediately for anything beyond a local demo using the **User
Profile** tab. You can update the username, display name, email, phone, and
password. Passwords are stored as salted PBKDF2 hashes and are never saved as
readable plaintext.

## Using the tool

1. **Scan Control tab** — enter your monitor-mode interface name, click
   **Start Scan**.
2. **Trusted AP Registry tab** — register your legitimate APs: SSID, BSSID,
   channel, encryption, vendor OUI. Do this *before* relying on detection,
   or everything will look "unknown."
3. **Live Monitor tab** — every AP seen on air, color-coded green
   (low/unknown), yellow (suspicious, score 31–50), red (high risk, score
   >50), per the scoring table from the project proposal. The Scan Control tab
   only starts/stops capture; open Live Monitor to select an AP.
4. **Incidents tab** — any AP that crosses 31 points gets an incident.
   Select it to see the reasons, then either:
   - **Mark False Positive / Whitelist** — requires a typed justification,
     adds the BSSID to the whitelist so it stops alerting.
   - **Confirm Rogue AP** — requires a typed justification, logs it as
     confirmed, and records an audit-only simulated deauthentication response.
     No wireless frames are transmitted.
   - After confirmation, choose **Start Simulated Response** or **Skip
     Response**. The report records the response start/end time and duration;
     the simulation never transmits packets.
   - During an active scan, the simulated response automatically ends when the
     target BSSID has not been detected for 15 seconds. The GUI and Discord
     alert report that the target is no longer visible and include the total
     simulated response duration.
   - An open or confirmed incident remains active for the same BSSID, so the
     dashboard and background monitor do not create duplicate incidents or
     duplicate Discord alerts while that incident is being handled.
   - The incident detail shows the elapsed response time while it is running
     and the final duration when the simulation ends. Select **Delete Incident**
     to permanently remove an incident and its response history after
     confirmation.
5. **Reports tab** — export all incidents + status to CSV for your writeup
   or supervisor demo.
6. **Discord Alerts tab** — paste an HTTPS Discord webhook URL, enable alerts,
   save the settings, and use **Send Test Alert** to verify it. New incidents
   are posted once with the SSID, BSSID, score, and detection reasons. The
   webhook URL is stored locally in `airguard.db`; do not share that database.
7. **User Profile tab** — update account information and change the password.
   The current password is required before accepting a new password.

## Background monitoring

To keep monitoring without the GUI open, configure Discord alerts in the
dashboard first, then start the headless monitor as root:

```bash
sudo ./venv/bin/python airguard_sentinel_gui.py --background \
  --interface wlx90de80fae2c7
```

The process sends one Discord notification for each newly created incident.
Open the regular dashboard separately to inspect the incident and use the
authorized response workflow. Stop the background monitor with `Ctrl+C`.

## Testing it without a live attacker

Run two access points you own with the **same SSID**:
- One registered as trusted (WPA2).
- A second, unregistered, set to **Open** encryption on a different channel.

You should see it scored ~95 ("Trusted SSID + unregistered BSSID" +40,
"Encryption downgrade" +30, "Vendor OUI mismatch" +15, "Channel anomaly" +10),
land in Incidents as HIGH RISK, and be resolvable via Whitelist or Confirm.

## Files

- `airguard_sentinel_gui.py` — the full application (DB layer, detection
  engine, scanner thread, Tkinter GUI).
- `requirements.txt` — Python dependencies.
- `airguard.db` — created automatically on first run (SQLite).

## Extending it (good next steps for your report)

- Wire `Database.change_password` to a GUI menu.
- Add a real IEEE OUI vendor-name lookup (Wireshark's `manuf` file).
- Add deauth-flood *detection* (count deauth frames/sec per BSSID) — this is
  passive detection, not an attack, and is a strong Evil-Twin indicator.
- Add email/Telegram push for HIGH RISK incidents.
- Add a PDF report (via `reportlab`) instead of CSV only.
