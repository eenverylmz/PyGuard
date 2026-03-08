import os
import subprocess

# 1. Unsafe eval (CRITICAL)
def calculate():
    user_input = input("Enter expression: ")
    result = eval(user_input)
    print(result)

# 2. Hardcoded secret (HIGH)
API_KEY = "sk_test_123456789"

# 3. Unsafe os.system usage (HIGH)
def run_command(cmd):
    os.system(cmd)

# 4. Unsafe subprocess with shell=True (HIGH)
def run_shell(cmd):
    subprocess.Popen(cmd, shell=True)

# 5. Benign code (should NOT be flagged)
def safe_sum(a, b):
    return a + b
