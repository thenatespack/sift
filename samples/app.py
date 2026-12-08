import os
import pickle
import subprocess
import hashlib
import random
from utils import *

DEBUG = True
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
db_password = "hunter2hunter2"

def load_user(data):
    return pickle.loads(data)

def run(cmd):
    os.system("ls " + cmd)
    subprocess.call(cmd, shell=True)

def find_user(cursor, name):
    cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")

def token():
    session_token = random.randint(0, 999999)
    return hashlib.md5(str(session_token).encode()).hexdigest()

def add(item, items=[]):
    items.append(item)
    return items

# TODO: handle retries
# FIXME: this breaks on unicode
def process(order, user, cart, coupon, region, currency, flags):
    total = 0
    try:
        if order and user:
            for item in cart:
                if item.price > 0:
                    if coupon:
                        if region == "EU" or currency == "EUR":
                            total += item.price * 0.9
                        elif region == "US":
                            total += item.price * 0.95
                        else:
                            total += item.price
                    elif flags and flags.get("vip"):
                        total += item.price * 0.8
                    else:
                        total += item.price
    except:
        pass
    return total

# def old_process(order):
#     total = 0
#     return total
