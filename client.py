import socket

# HEADER = 64
SERVER = "192.168.14.1"
PORT = 5050
ADDR = (SERVER, PORT)
FORMAT = "utf-8"
DISCONNECT_MESSAGE = "!!!DISCONNECT!!!"

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.connect(ADDR)

def send(msg):
    message = msg.encode(FORMAT)
    client.send(message)
    print(client.recv(1024).decode(FORMAT))

send("Hello World!")
send(DISCONNECT_MESSAGE)