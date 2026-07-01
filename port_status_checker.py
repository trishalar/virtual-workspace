"""
Port Status Checker
Checks whether a specific port on a given host is open or closed.
"""

import socket
import sys


def check_port(host: str, port: int, timeout: float = 2.0) -> dict:
    """Attempt a TCP connection to determine if the port is open."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            is_open = result == 0
    except socket.gaierror:
        return {"host": host, "port": port, "status": "error", "message": "Hostname could not be resolved."}
    except socket.timeout:
        return {"host": host, "port": port, "status": "filtered", "message": "Connection timed out (port may be filtered)."}
    except Exception as e:
        return {"host": host, "port": port, "status": "error", "message": str(e)}

    status = "open" if is_open else "closed"
    return {"host": host, "port": port, "status": status, "message": ""}


def get_service_hint(port: int) -> str:
    """Return a common service name for well-known ports."""
    common = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
        80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
        3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
        8080: "HTTP-Alt", 27017: "MongoDB"
    }
    return common.get(port, "Unknown service")


def main():
    print("=" * 45)
    print("          Port Status Checker")
    print("=" * 45)

    while True:
        print("\nEnter 'quit' at any prompt to exit.")

        host = input("Host / IP address (e.g. localhost or 192.168.1.1): ").strip()
        if host.lower() == "quit":
            print("Goodbye!")
            break

        port_input = input("Port number (1-65535): ").strip()
        if port_input.lower() == "quit":
            print("Goodbye!")
            break

        try:
            port = int(port_input)
            if not (1 <= port <= 65535):
                print("Port must be between 1 and 65535.")
                continue
        except ValueError:
            print("Invalid port number.")
            continue

        print(f"\nChecking {host}:{port} ...")
        result = check_port(host, port)

        service = get_service_hint(port)
        status = result["status"].upper()

        print(f"\n--- Result ---")
        print(f"Host    : {result['host']}")
        print(f"Port    : {result['port']}  ({service})")
        print(f"Status  : {status}")

        if result["message"]:
            print(f"Note    : {result['message']}")

        if result["status"] == "open":
            print("The port is reachable. A service may be listening.")
        elif result["status"] == "closed":
            print("The port is not accepting connections.")
        elif result["status"] == "filtered":
            print("The port is filtered — a firewall may be blocking it.")


if __name__ == "__main__":
    main()
