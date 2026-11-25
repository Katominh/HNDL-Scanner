import socket, threading, ssl

hostname = "badssl.com"
# HEADER = "64"
SERVER = socket.gethostbyname(socket.gethostname())
PORT = 5050
ADDR = (SERVER, PORT)
FORMAT = "utf-8"
DISCONNECT_MESSAGE = "!!!DISCONNECT!!!"

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(ADDR)


def handle_client(conn, addr):
    print(f"[NEW CONNECTION] {addr} connected.")
    connected = True
    try:
        while connected:
            data = conn.recv(1024)
            if not data:
                break
            msg = data.decode(FORMAT)
            if msg == DISCONNECT_MESSAGE:
                connected = False
            print(f"[{addr}] {msg}")
    finally:
        conn.close()


def start():
    server.listen()
    server.settimeout(1)
    print(f"[LISTENING] Server is listening on {SERVER}:{PORT}")

    try:
        while True:
            try:
                conn, addr = server.accept()
            except socket.timeout:
                continue
            thread = threading.Thread(
                target=handle_client, args=(conn, addr), daemon=True
            )
            thread.start()
            print(f"[ACTIVE CONNECTIONS] {threading.active_count() - 1}")
    finally:
        server.close()


if __name__ == "__main__":
    print(f"[STARTING] Server is starting on {SERVER}:{PORT}")
    try:
        start()
    except KeyboardInterrupt:
        print("\n[STOPPING] Server stopped.")
