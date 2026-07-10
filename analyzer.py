from pathlib import Path
from collections import Counter
import re
import sys
import csv
import matplotlib.pyplot as plt
import argparse

LOG_FILE = Path.home() / "Documents/H4ck/log-analyzer-demo/logs/sample_auth.log"

REPORT_DIRECTORY = Path("reports")

REPORT_FILE = REPORT_DIRECTORY / "security_report.csv"

CHART_FILE = REPORT_DIRECTORY / "failed_logins_by_ip.png"

BRUTE_FORCE_THRESHOLD = 5


FAILED_LOGIN_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*"
    r"Failed password for (?:invalid user )?"
    r"(?P<username>\S+) from "
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

SUCCESSFUL_LOGIN_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*"
    r"Accepted (?:password|publickey) for "
    r"(?P<username>\S+) from "
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


def parse_log_file(log_file: Path) -> list[dict]:
    """Read an authentication log and extract SSH login events."""

    events = []

    if not log_file.exists():
        raise FileNotFoundError(f"Log file not found: {log_file}")

    with log_file.open("r", encoding="utf-8", errors="ignore") as file:
        for line_number, line in enumerate(file, start=1):
            failed_match = FAILED_LOGIN_PATTERN.search(line)

            if failed_match:
                events.append(
                    {
                        "line_number": line_number,
                        "timestamp": failed_match.group("timestamp"),
                        "username": failed_match.group("username"),
                        "ip_address": failed_match.group("ip"),
                        "status": "FAILED",
                    }
                )
                continue

            successful_match = SUCCESSFUL_LOGIN_PATTERN.search(line)

            if successful_match:
                events.append(
                    {
                        "line_number": line_number,
                        "timestamp": successful_match.group("timestamp"),
                        "username": successful_match.group("username"),
                        "ip_address": successful_match.group("ip"),
                        "status": "SUCCESS",
                    }
                )

    return events


def print_events(events: list[dict]) -> None:
    """Display parsed security events."""

    if not events:
        print("No SSH authentication events were found.")
        return

    print("\nSSH Authentication Events")
    print("=" * 85)

    for event in events:
        print(
            f"{event['timestamp']:<16} "
            f"{event['status']:<8} "
            f"User: {event['username']:<12} "
            f"IP: {event['ip_address']}"
        )

    print("=" * 85)
    print(f"Total events: {len(events)}")



def detect_brute_force_attacks(
    events: list[dict],
    threshold: int = BRUTE_FORCE_THRESHOLD,
) -> list[dict]:
    """Detect IP addresses exceeding the failed-login threshold."""

    failed_ips = Counter(
        event["ip_address"]
        for event in events
        if event["status"] == "FAILED"
    )

    alerts = []

    for ip_address, failed_attempts in failed_ips.items():
        if failed_attempts >= threshold:
            alerts.append(
                {
                    "ip_address": ip_address,
                    "failed_attempts": failed_attempts,
                    "alert_type": "Possible SSH brute-force attack",
                    "severity": get_severity(failed_attempts),
                }
            )

    return sorted(
        alerts,
        key=lambda alert: alert["failed_attempts"],
        reverse=True,
    )


def get_severity(failed_attempts: int) -> str:
    """Assign a severity level based on the number of failures."""

    if failed_attempts >= 15:
        return "CRITICAL"

    if failed_attempts >= 10:
        return "HIGH"

    if failed_attempts >= 5:
        return "MEDIUM"

    return "LOW"


def print_alerts(alerts: list[dict]) -> None:
    """Display detected security alerts."""

    print("\nSecurity Alerts")
    print("=" * 75)

    if not alerts:
        print("No brute-force attacks were detected.")
        return

    for alert in alerts:
        print(
            f"[{alert['severity']}] "
            f"{alert['alert_type']} | "
            f"IP: {alert['ip_address']} | "
            f"Failures: {alert['failed_attempts']}"
        )

    print("=" * 75)
    print(f"Total alerts: {len(alerts)}")



def detect_success_after_failures(
    events: list[dict],
    minimum_failures: int = 3,
) -> list[dict]:
    """Detect successful logins from an IP after repeated failures."""

    failure_counts = Counter()
    suspicious_successes = []

    for event in events:
        ip_address = event["ip_address"]

        if event["status"] == "FAILED":
            failure_counts[ip_address] += 1

        elif (
            event["status"] == "SUCCESS"
            and failure_counts[ip_address] >= minimum_failures
        ):
            suspicious_successes.append(
                {
                    "ip_address": ip_address,
                    "username": event["username"],
                    "timestamp": event["timestamp"],
                    "previous_failures": failure_counts[ip_address],
                    "severity": "HIGH",
                    "alert_type": "Successful login after repeated failures",
                }
            )

    return suspicious_successes


def print_suspicious_successes(alerts: list[dict]) -> None:
    """Display successful logins that followed repeated failures."""

    print("\nSuspicious Successful Logins")
    print("=" * 85)

    if not alerts:
        print("No suspicious successful logins were detected.")
        return

    for alert in alerts:
        print(
            f"[{alert['severity']}] "
            f"{alert['alert_type']} | "
            f"IP: {alert['ip_address']} | "
            f"User: {alert['username']} | "
            f"Previous failures: {alert['previous_failures']} | "
            f"Time: {alert['timestamp']}"
        )

    print("=" * 85)


def generate_csv_report(
    report_rows: list[dict],
    report_file: Path = REPORT_FILE,
) -> None:
    """
    Save the structured security report to CSV.
    """

    report_file.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    fieldnames = [
        "ip_address",
        "alert_type",
        "severity",
        "failed_attempts",
        "targeted_username",
        "successful_after_failures",
        "first_seen",
        "last_seen",
    ]

    with report_file.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=fieldnames,
        )

        writer.writeheader()
        writer.writerows(report_rows)

    print(f"\nCSV report created: {report_file}")


def generate_failed_login_chart(
    events: list[dict],
    chart_file: Path = CHART_FILE,
) -> None:
    """Generate a bar chart showing failed logins per IP."""

    failed_ips = Counter(
        event["ip_address"]
        for event in events
        if event["status"] == "FAILED"
    )

    if not failed_ips:
        print("No failed login data available for the chart.")
        return

    chart_file.parent.mkdir(parents=True, exist_ok=True)

    sorted_results = sorted(
        failed_ips.items(),
        key=lambda item: item[1],
        reverse=True,
    )

    ip_addresses = [item[0] for item in sorted_results]
    attempts = [item[1] for item in sorted_results]

    plt.figure(figsize=(10, 6))
    plt.bar(ip_addresses, attempts)
    plt.title("Failed SSH Login Attempts by IP Address")
    plt.xlabel("IP Address")
    plt.ylabel("Number of Failed Attempts")
    plt.xticks(rotation=30, ha="right")
    plt.tight_layout()
    plt.savefig(chart_file)
    plt.close()

    print(f"Chart created: {chart_file}")


def parse_arguments() -> argparse.Namespace:
    """Read command-line arguments."""

    parser = argparse.ArgumentParser(
        description="Analyze Linux SSH authentication logs."
    )

    parser.add_argument(
        "--log-file",
        type=Path,
        default=LOG_FILE,
        help="Path to the Linux authentication log file.",
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=BRUTE_FORCE_THRESHOLD,
        help="Failed login threshold for brute-force detection.",
    )

    return parser.parse_args()


def main() -> None:
    try:
        events = parse_log_file(LOG_FILE)

        print_events(events)

        brute_force_alerts = detect_brute_force_attacks(
            events
        )
        print_alerts(brute_force_alerts)

        suspicious_successes = (
            detect_success_after_failures(events)
        )
        print_suspicious_successes(
            suspicious_successes
        )

        report_rows = build_security_report(
            events,
            brute_force_alerts,
            suspicious_successes,
        )

        generate_csv_report(report_rows)
        generate_failed_login_chart(events)

    except FileNotFoundError as error:
        print(f"Error: {error}")
        sys.exit(1)

    except PermissionError:
        print(
            f"Error: Permission denied while reading "
            f"{LOG_FILE}"
        )
        sys.exit(1)

    except OSError as error:
        print(
            f"Error while reading the log file: {error}"
        )
        sys.exit(1)

        
def build_security_report(
    events: list[dict],
    brute_force_alerts: list[dict],
    suspicious_successes: list[dict],
) -> list[dict]:
    """
    Build a structured security report for each suspicious IP address.
    """

    report_rows = []

    suspicious_success_ips = {
        alert["ip_address"]: alert
        for alert in suspicious_successes
    }

    for alert in brute_force_alerts:
        ip_address = alert["ip_address"]

        matching_events = [
            event
            for event in events
            if event["ip_address"] == ip_address
        ]

        usernames = sorted(
            {
                event["username"]
                for event in matching_events
            }
        )

        timestamps = [
            event["timestamp"]
            for event in matching_events
        ]

        suspicious_success = suspicious_success_ips.get(
            ip_address
        )

        report_rows.append(
            {
                "ip_address": ip_address,
                "alert_type": alert["alert_type"],
                "severity": alert["severity"],
                "failed_attempts": alert["failed_attempts"],
                "targeted_username": ", ".join(usernames),
                "successful_after_failures": (
                    "Yes"
                    if suspicious_success
                    else "No"
                ),
                "first_seen": timestamps[0],
                "last_seen": timestamps[-1],
            }
        )

    return report_rows


if __name__ == "__main__":
    main()