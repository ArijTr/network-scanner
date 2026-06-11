import socket


def grab_banner(host: str, port: int, timeout=2.0) -> str:
    try:
        with socket.create_connection((host, port), timeout) as s:
            s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            return s.recv(1024).decode(errors="ignore").strip()
    except Exception:
        return ""
