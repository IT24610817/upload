import socket
import sys
import time

SERVER_HOST="127.0.0.1"
SERVER_PORT= 50817
BUFFER_SIZE= 4096

def send_framed_message(sock,message):
	msg_bytes=message.encode('utf-8')
	length=len(msg_bytes)
	header= f"LEN:{length}\n"

	header_bytes=header.encode('utf-8')
	try:
		sock.sendall(header_bytes)
		sock.sendall(msg_bytes)
		return True

	except Exception as e:
		printf(f"[ERROR] Failed to send message : {e}")
		return False 

def receive_response(sock):
	response=b""

	try:
		while True:
			chunk=sock.recv(1)
			if not chunk:
				return None
			response+=chunk

			if b"\n" in response:
				break
		return response.decode('utf-8').strip()
	except Exception as e:
		print(f"[ERROR] Failed to receive response: {e}")
		return None

def connect_to_server():
	try:
		sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
		sock.settimeout(10)

		print(f"[CLIENT] Connecting to {SERVER_HOST}:{SERVER_PORT}...")

		sock.connect((SERVER_HOST,SERVER_PORT))
		sock.settimeout(30)
		print(f"[CLIENT] Connected successfully")
		return sock
	except ConnectionRefusedError:
		print(f"[ERROR] Connection refused ")
		print(f"[ERROR] Make sure server is running")
		return None
	except socket.timeout:
		printf(f"[ERROR]Connection timed out")
		print(f"[ERROR] Make sure IP and Port are correct")
		return None
	except Exception as e:
		print("f[ERROR] Connection failed: {e}")
		return None

def print_help():
	print("\n--------------------------------")
	print("ALL COMMANDS")
	print("----------------------------------\n")
	print(" REGISTER <username> <password>     For create new account\n")
	print(" LOGIN <username> <password>    For Log into your account\n")
	print(" LOGOUT  Logout from your account\n")
	print(" WHOAMI show current username\n")
	print(" QUIT    dissconnect from the server\n")
	print(" help  to show all the commands\n")
	print("-----------------------------------\n")




def print_response(response):
	if response is None:
		print("[SERVER] No response")
		return
	if response.startswith("OK"):
		print(f"[SERVER] OK {response}")
	elif response.startswith("ERR"):
		print(f"[SERVER] ERROR {response}")
	else:
		print(f"[SERVER] {response}")

def validate_command(command):
	if not command or len(command.strip())==0:
		return False

	parts=command.strip().split()
	cmd=parts[0].upper()

	if cmd =="REGISTER":
		if len(parts)!=3:
			print("[CLIENT] Usage: REGISTER <username> <password>")
			return False
	elif cmd=="LOGIN":
		if len(parts)!=3:
			print("[CLIENT] Usage: LOGIN <username> <password>")
			return False
	elif cmd=="LOGOUT":
		if len(parts)!=1:
			print("[CLIENT] Usage :LOGOUT")
			return False
	elif cmd=="WHOAMI":
		if len(parts)!=1:
			print("[CLIENT} Usage:WHOAMI")
			return False
	elif cmd=="QUIT":
		if len(parts)!=1:
			print("[CLIENT] Usage: QUIT")
			return False
	return True

def run_client():
	print("TCP CLIENT")
	print("\n-----------------------------------------------\n")
	print(f" SERVER: {SERVER_HOST}: {SERVER_PORT}")
	print("\n-----------------------------------------------\n")
	print("   Type  help command to see all commands")
	print("\n-----------------------------------------------\n")

	sock=connect_to_server()

	if sock is None:
		sys.exit(1)

	welcome=receive_response(sock)
	sock.settimeout(30)
	if welcome:
		print_response(welcome)
		print()
	while True:
		try:
			user_input=input("ie2102> ").strip()
		except KeyboardInterrupt:
			print("\n[CLIENT] Interrupted. ")
			try:
				send_framed_message(sock,"QUIT")
				receive_response(sock)
			except:
				pass
			break

		except EOFError:
			print("\n[CLIENT] Input ended")
			break
		if not user_input:
			continue
		if user_input.lower()=="help":
			print_help()
			continue
		if user_input.lower()=="exit":
			user_input="QUIT"
		if not validate_command(user_input):
			continue

		parts=user_input.split(maxsplit=1)
		cmd=parts[0].upper()

		if len(parts)>1:
			message=cmd+" "+parts[1]
		else:
			message=cmd

		if len(message.encode('utf-8'))>4096:
			print("[CLIENT] Error: Message too long max 4096 bytes")
			continue
		print(f"[CLIENT] Sending: {message}")

		success=send_framed_message(sock,message)

		if not success:
			print("[CLIENT] Failed to send.Connection maybe  lost.")
			break

		response=receive_response(sock)

		if response is None:
			print("[CLIENT] Connection to server lost.")
			break

		print_response(response)
		print()

		if message=="QUIT":
			print("[CLIENT] Disconnected from server.")
			break

	try:
		sock.close()
		print("[CLIENT] socket closed")
	except:
		pass




if __name__=="__main__":
	if len(sys.argv)==3:
		SERVER_HOST=sys.argv[1]
		SERVER_PORT=int(sys.argv[2])

	elif len(sys.argv)==2:
		SERVER_HOST=sys.argv[1]

	run_client()

