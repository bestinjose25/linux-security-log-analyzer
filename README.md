# 🛡️ Mini Security Operations Center (SOC) – Linux Log Analyzer

I built this project to get hands-on with what a real SOC analyst actually does day to day: staring at authentication logs, spotting the noise from the signal, and figuring out when a login attempt is just someone fat-fingering their password versus an actual brute-force attack in progress.

It's a small Python toolkit that generates realistic Linux SSH authentication logs, analyzes them for suspicious activity, and pulls everything together into a web dashboard you can actually look at instead of squinting at raw log files.

Think of it as a sandbox version of Blue Team work — log analysis, brute-force detection, incident triage, and reporting — without needing access to a real production server (or risking anyone's actual data).

---

## 📌 What it does

### Log generator
Spins up realistic-looking SSH auth logs on demand, including:
- Normal successful logins
- Failed login attempts
- Full-on brute-force attack patterns
- The sketchy case where someone finally succeeds *after* a bunch of failed attempts

Everything is fictional — made-up servers, users, and IPs — so it's safe to publish and safe to poke around in.

### Security log analyzer
This is the core of the project. It parses the logs and:
- Flags successful and failed logins
- Detects brute-force attempts
- Catches suspicious successful logins that follow a string of failures (a classic sign someone eventually guessed right)
- Assigns severity levels to each event
- Puts it all together into a structured report

### Reporting
- Exports findings as a CSV report
- Generates a quick visualization of failed login activity
- Summarizes which IPs are behaving badly
- Tallies up failed attempts per source

### Dashboard
A lightweight Flask dashboard so you're not just staring at a spreadsheet:
- Summary cards for total alerts
- A breakdown of critical vs. high-severity events
- Suspicious login call-outs
- A chart of failed logins
- A full alerts table

---

# 🏗 Project structure

```
mini-soc-linux-log-analyzer/
│
├── analyzer.py
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── generator/
│   └── generate_logs.py
│
├── logs/
│   └── sample_auth.log
│
├── reports/
│   ├── security_report.csv
│   └── failed_logins_by_ip.png
│
├── static/
│   ├── style.css
│   └── failed_logins_by_ip.png
│
├── templates/
│   └── dashboard.html
│
└── screenshots/
```

---

# ⚙️ Built with

- Python 3
- Flask
- Pandas
- Matplotlib
- pathlib
- Regex (for parsing the raw log lines)
- CSV
- Simulated Linux authentication logs

---

# 🚀 Getting started

Clone it down:

```bash
git clone https://github.com/YOUR_USERNAME/linux-security-log-analyzer.git
cd linux-security-log-analyzer
```

Set up a virtual environment (always a good habit):

```bash
python3 -m venv venv
```

Activate it —

Linux/macOS:
```bash
source venv/bin/activate
```

Windows:
```powershell
venv\Scripts\activate
```

Then install the dependencies:

```bash
pip install -r requirements.txt
```

---

# ▶️ How to use it

## 1. Generate some sample logs

```bash
python generator/generate_logs.py
```

This drops a fresh log file at `logs/sample_auth.log`.

## 2. Run the analyzer

```bash
python analyzer.py
```

This produces `reports/security_report.csv` and a chart at `reports/failed_logins_by_ip.png`.

## 3. Fire up the dashboard

```bash
python app.py
```

Then just open `http://127.0.0.1:5000` in your browser and explore the results.

---

# 📊 What the output looks like

Console output while parsing:

```
SSH Authentication Events
==============================

FAILED LOGIN
User: root
IP: 203.0.113.10

FAILED LOGIN
User: admin
IP: 203.0.113.20

SUCCESSFUL LOGIN
User: analyst
IP: 192.0.2.10

==============================
```

And when a brute-force pattern gets flagged:

```
CRITICAL

Possible SSH Brute Force Attack

IP:
203.0.113.20

Attempts:
30
```

---

# 📈 Dashboard

Once it's running, the dashboard gives you a quick at-a-glance view:

- Total security alerts
- Critical alerts
- High-severity alerts
- Suspicious successful logins
- A chart of failed logins by IP
- The full alert table for digging deeper

---

# 📷 Screenshots

I'll add real screenshots here once I've run through the app a few times — for now, here's where they'll live:

```
screenshots/
├── dashboard.png
├── security_report.png
└── failed_login_chart.png
```

```markdown
## Dashboard
![Dashboard](screenshots/dashboard.png)

## Failed Login Chart
![Chart](screenshots/failed_login_chart.png)
```

---

# 🔐 A quick note on the data

Nothing in this repo is real. The `sample_auth.log` file is entirely synthetic — fictional users, fictional servers, fictional IPs, fictional everything. No personal data, no production data, nothing you'd need to worry about. It exists purely so the analyzer has something realistic to chew on.

---

# 🎯 Why I built this

Mostly to get practical reps in on things that matter for Blue Team / SOC work:

- Reading and parsing Linux authentication logs
- Automating repetitive analysis with Python
- Thinking through what actually counts as "suspicious" activity
- Building out incident detection logic from scratch
- Turning raw findings into a report someone could actually use
- Wiring up a dashboard so the data doesn't just sit in a CSV file

---

# 🔮 Where I'd like to take this next

There's a lot of room to grow this project. On my list:

- Email alerts when something critical is detected
- JSON export alongside the CSV report
- Live log monitoring instead of static file analysis
- IP geolocation for suspicious sources
- A search feature for the dashboard
- Filters on the dashboard (by severity, by date, by IP)
- Swapping CSV storage for a proper SQLite database
- Docker support so it's easier to spin up
- A REST API layer
- Integration with tools like Wazuh or Splunk
- Mapping detections to MITRE ATT&CK techniques
- Automatic firewall rule suggestions based on detected threats

---

# 👨‍💻 About me

**Bestin Jose**

MSc Web and Data Science, University of Koblenz

I'm into cybersecurity, SOC/Blue Team work, Python automation, and Linux security in general — this project is part of that learning process, and I'll keep iterating on it as I pick up new skills.

---

# 📄 License

MIT License.
