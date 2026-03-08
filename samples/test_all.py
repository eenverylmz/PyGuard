#Bu bir test dosyasıdır ve çeşitli güvenlik açıklarını içerir.
import os
import subprocess
import pickle
import yaml
import hashlib
import random

# ======================================================
# 1. Hardcoded Secrets (HIGH)
# ======================================================
API_KEY = "sk_live_1234567890abcdef"
PASSWORD = "supersecretpassword"

# ======================================================
# 2. Unsafe eval (CRITICAL)
# ======================================================
def unsafe_eval():
    user_input = input("Enter expression: ")
    eval(user_input)

# ======================================================
# 3. Unsafe exec (CRITICAL)
# ======================================================
def unsafe_exec(code):
    exec(code)

# ======================================================
# 4. Unsafe os.system (HIGH)
# ======================================================
def unsafe_os_system(cmd):
    os.system(cmd)

# ======================================================
# 5. Unsafe subprocess with shell=True (HIGH)
# ======================================================
def unsafe_subprocess(cmd):
    subprocess.Popen(cmd, shell=True)

# ======================================================
# 6. Insecure pickle deserialization (CRITICAL)
# ======================================================
def insecure_pickle(data):
    pickle.loads(data)

# ======================================================
# 7. Insecure YAML load (HIGH)
# ======================================================
def insecure_yaml(data):
    yaml.load(data)

# ======================================================
# 8. Weak cryptography (HIGH)
# ======================================================
def weak_crypto_md5(password):
    return hashlib.md5(password.encode()).hexdigest()

def weak_crypto_sha1(password):
    return hashlib.sha1(password.encode()).hexdigest()

# ======================================================
# 9. Insecure random usage (MEDIUM)
# ======================================================
def insecure_random_token():
    return random.randint(1000, 9999)

def insecure_random_float():
    return random.random()

# ======================================================
# 10. Bare except (LOW)
# ======================================================
def bad_exception_handling():
    try:
        1 / 0
    except:
        pass