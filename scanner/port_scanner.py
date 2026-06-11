import socket
from concurrent.futures import ThreadPoolExecutor
from scanner.banner_grabber import grab_banner


def scan_port(host: str, port: int, timeout=1.0) -> dict:
    try:
        with socket.create_connection((host, port), timeout):
            banner = grab_banner(host, port)
            return {"port": port, "state": "open", "banner": banner}
    except (socket.timeout, ConnectionRefusedError, OSError):
        return {"port": port, "state": "closed"}


def scan_range(host: str, ports, timeout=1.0) -> list:
    with ThreadPoolExecutor(max_workers=100) as ex:
        return list(ex.map(lambda p: scan_port(host, p), ports))
