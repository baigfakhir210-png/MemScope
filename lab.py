import time, os
PASSWORD_MARKER = "SECRET_PASSWORD_123"
HEX_MARKER = b'\xde\xad\xbe\xef'
REGEX_MARKER = "API_KEY_98765"
print(f"[*] Lab Target Started. PID: {os.getpid()}")
while True: time.sleep(1)
