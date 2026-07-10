from pathlib import Path

import pandas as pd
from flask import Flask, render_template


app = Flask(__name__)

REPORT_FILE = Path("reports/security_report.csv")


def load_security_report() -> pd.DataFrame:
    """
    Load the generated security report.

    Returns an empty DataFrame if the report does not exist.
    """

    if not REPORT_FILE.exists():
        return pd.DataFrame()

    try:
        return pd.read_csv(REPORT_FILE)

    except pd.errors.EmptyDataError:
        return pd.DataFrame()

    except Exception as error:
        print(f"Could not load security report: {error}")
        return pd.DataFrame()


@app.route("/")
def dashboard():
    report = load_security_report()

    if report.empty:
        return render_template(
            "dashboard.html",
            alerts=[],
            total_alerts=0,
            critical_alerts=0,
            high_alerts=0,
            suspicious_successes=0,
            report_available=False,
        )

    total_alerts = len(report)

    critical_alerts = len(
        report[
            report["severity"].str.upper() == "CRITICAL"
        ]
    )

    high_alerts = len(
        report[
            report["severity"].str.upper() == "HIGH"
        ]
    )

    suspicious_successes = len(
        report[
            report["successful_after_failures"]
            .astype(str)
            .str.lower()
            == "yes"
        ]
    )

    alerts = report.to_dict(orient="records")

    return render_template(
        "dashboard.html",
        alerts=alerts,
        total_alerts=total_alerts,
        critical_alerts=critical_alerts,
        high_alerts=high_alerts,
        suspicious_successes=suspicious_successes,
        report_available=True,
    )


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True,
    )
