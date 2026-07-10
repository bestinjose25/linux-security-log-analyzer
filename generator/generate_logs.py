from datetime import datetime, timedelta
from pathlib import Path
import random


# Output file that will contain the generated sample logs
OUTPUT_FILE = Path("logs/sample_auth.log")

# Fixed seed makes the generated output reproducible
random.seed(42)


SERVERS = [
    "web-server",
    "db-server",
    "mail-server",
]

NORMAL_USERS = [
    "analyst",
    "developer",
    "administrator",
    "backupuser",
]

ATTACKED_USERS = [
    "root",
    "admin",
    "ubuntu",
    "test",
]

NORMAL_IPS = [
    "192.0.2.10",
    "192.0.2.15",
    "198.51.100.10",
    "198.51.100.15",
]

ATTACKER_IPS = [
    "203.0.113.10",
    "203.0.113.20",
    "203.0.113.30",
]


def format_timestamp(date_time: datetime) -> str:
    """
    Convert a datetime into Linux authentication log format.

    Example:
    Jul 10 08:15:21
    """

    return date_time.strftime("%b %d %H:%M:%S")


def create_successful_login(
    date_time: datetime,
    process_id: int,
) -> str:
    """
    Create one normal successful SSH login event.
    """

    server = random.choice(SERVERS)
    username = random.choice(NORMAL_USERS)
    ip_address = random.choice(NORMAL_IPS)
    port = random.randint(40000, 60000)
    authentication_method = random.choice(
        ["password", "publickey"]
    )

    return (
        f"{format_timestamp(date_time)} "
        f"{server} sshd[{process_id}]: "
        f"Accepted {authentication_method} for {username} "
        f"from {ip_address} port {port} ssh2"
    )


def create_failed_login(
    date_time: datetime,
    process_id: int,
) -> str:
    """
    Create one ordinary failed SSH login event.
    """

    server = random.choice(SERVERS)
    username = random.choice(ATTACKED_USERS)
    ip_address = random.choice(ATTACKER_IPS)
    port = random.randint(40000, 65000)

    return (
        f"{format_timestamp(date_time)} "
        f"{server} sshd[{process_id}]: "
        f"Failed password for {username} "
        f"from {ip_address} port {port} ssh2"
    )


def create_brute_force_attack(
    start_time: datetime,
    start_process_id: int,
    attempts: int = 10,
) -> list[str]:
    """
    Create repeated failed logins from the same IP address.

    This simulates a possible SSH brute-force attack.
    """

    logs = []

    server = random.choice(SERVERS)
    username = random.choice(ATTACKED_USERS)
    ip_address = random.choice(ATTACKER_IPS)

    for attempt in range(attempts):
        event_time = start_time + timedelta(
            seconds=attempt * 4
        )

        process_id = start_process_id + attempt
        port = random.randint(40000, 65000)

        logs.append(
            f"{format_timestamp(event_time)} "
            f"{server} sshd[{process_id}]: "
            f"Failed password for {username} "
            f"from {ip_address} port {port} ssh2"
        )

    return logs


def create_success_after_failures(
    start_time: datetime,
    start_process_id: int,
    number_of_failures: int = 6,
) -> list[str]:
    """
    Create repeated failed logins followed by one successful login.

    This simulates a potentially compromised account.
    """

    logs = []

    server = random.choice(SERVERS)
    username = random.choice(ATTACKED_USERS)
    ip_address = random.choice(ATTACKER_IPS)

    for attempt in range(number_of_failures):
        event_time = start_time + timedelta(
            seconds=attempt * 5
        )

        process_id = start_process_id + attempt
        port = random.randint(40000, 65000)

        logs.append(
            f"{format_timestamp(event_time)} "
            f"{server} sshd[{process_id}]: "
            f"Failed password for {username} "
            f"from {ip_address} port {port} ssh2"
        )

    success_time = start_time + timedelta(
        seconds=number_of_failures * 5
    )

    success_process_id = (
        start_process_id + number_of_failures
    )

    success_port = random.randint(40000, 65000)

    logs.append(
        f"{format_timestamp(success_time)} "
        f"{server} sshd[{success_process_id}]: "
        f"Accepted password for {username} "
        f"from {ip_address} port {success_port} ssh2"
    )

    return logs


def generate_logs() -> list[str]:
    """
    Generate all sample authentication log events.
    """

    logs = []

    current_time = datetime(
        2026,
        7,
        10,
        8,
        0,
        0,
    )

    process_id = 1000

    # Create 100 normal successful logins
    for _ in range(100):
        logs.append(
            create_successful_login(
                current_time,
                process_id,
            )
        )

        current_time += timedelta(
            seconds=random.randint(20, 120)
        )

        process_id += 1

    # Create 40 ordinary failed logins
    for _ in range(40):
        logs.append(
            create_failed_login(
                current_time,
                process_id,
            )
        )

        current_time += timedelta(
            seconds=random.randint(10, 60)
        )

        process_id += 1

    # Create 3 brute-force attack groups
    for _ in range(3):
        attack_logs = create_brute_force_attack(
            start_time=current_time,
            start_process_id=process_id,
            attempts=10,
        )

        logs.extend(attack_logs)

        current_time += timedelta(minutes=5)
        process_id += 10

    # Create one suspicious successful login
    # after 6 failed attempts
    suspicious_logs = create_success_after_failures(
        start_time=current_time,
        start_process_id=process_id,
        number_of_failures=6,
    )

    logs.extend(suspicious_logs)

    current_time += timedelta(minutes=5)
    process_id += 7

    return logs


def save_logs(logs: list[str]) -> None:
    """
    Save all generated logs to logs/sample_auth.log.
    """

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with OUTPUT_FILE.open(
        "w",
        encoding="utf-8",
    ) as file:
        for log_line in logs:
            file.write(log_line + "\n")


def main() -> None:
    logs = generate_logs()
    save_logs(logs)

    print(
        "Sample authentication log created successfully."
    )
    print(f"File location: {OUTPUT_FILE}")
    print(f"Total log entries: {len(logs)}")


if __name__ == "__main__":
    main()