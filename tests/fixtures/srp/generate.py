# Reference values for cordblood's SRP code, from pycognito's implementation,
# on invented inputs only. Run with -I from a venv that has pycognito.
import base64, hashlib, hmac, json, sys
import pycognito.aws_srp as s

pool = "us-west-2_ExamplePool"
user_id = "00000000-0000-4000-8000-000000000001"
password = "Example-Passw0rd!"
small_a = int("abcdef0000000001" * 16, 16) % s.hex_to_long(s.N_HEX)
salt_hex = "9f2a6b1c0d3e4f5a6b7c8d9e0f1a2b3c"
small_b = int("fedcba0000000002" * 16, 16)
secret_block = base64.standard_b64encode(bytes(24)).decode()
timestamp = "Mon Jan 5 09:07:03 UTC 2026"

N = s.hex_to_long(s.N_HEX); g = s.hex_to_long(s.G_HEX)
k = s.hex_to_long(s.hex_hash("00" + s.N_HEX + "0" + s.G_HEX))
up = s.hash_sha256(f"{pool.split('_')[1]}{user_id}:{password}".encode())
x = s.hex_to_long(s.hex_hash(s.pad_hex(salt_hex) + up))
v = pow(g, x, N)
big_b = (k * v + pow(g, small_b, N)) % N

class H(s.AWSSRP):
    def __init__(self):
        self.pool_id = pool; self.password = password; self.client_secret = None; self.device_key = None
        self.big_n = N; self.val_g = g; self.val_k = k
        self.small_a_value = small_a; self.large_a_value = pow(g, small_a, N)

h = H()
hkdf = h.get_password_authentication_key(user_id, password, big_b, salt_hex)
msg = bytearray(pool.split("_")[1], "utf-8") + bytearray(user_id, "utf-8") + base64.standard_b64decode(secret_block) + bytearray(timestamp, "utf-8")
sig = base64.standard_b64encode(hmac.new(hkdf, msg, hashlib.sha256).digest()).decode()
json.dump({
    "_note": "Invented inputs; expected values computed with pycognito's aws_srp (tests/fixtures/srp/README.md).",
    "pool_id": pool, "user_id_for_srp": user_id, "password": password,
    "small_a_hex": format(small_a, "x"), "salt_hex": salt_hex, "srp_b_hex": format(big_b, "x"),
    "secret_block": secret_block, "timestamp": timestamp,
    "k_hex": format(k, "x"), "srp_a_hex": format(h.large_a_value, "x"),
    "u_hex": format(s.calculate_u(h.large_a_value, big_b), "x"),
    "hkdf_hex": hkdf.hex(), "signature": sig,
}, sys.stdout, indent=2)
print()
