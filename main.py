import requests
import base64
import time
import hmac
import hashlib
import struct


def HOTP(K, C, digits=10):
    K_bytes = str.encode(K)
    C_bytes = struct.pack(">Q", C)
    hmac_sha512 = hmac.new(key = K_bytes, msg=C_bytes,
        digestmod=hashlib.sha512).hexdigest()
    return Truncate(hmac_sha512)[-digits:]

def Truncate(hmac_sha512):
    offset=int(hmac_sha512[-1], 16)
    binary=int(hmac_sha512[(offset *2):((offset*2)+8)],16)&0x7FFFFFFF
    return str(binary)

def TOTP(K, digits=10, timeref =0, timestep=30):
    C=int(time.time()-timeref)//timestep
    return HOTP(K,C,digits=digits)



def access_api(url, user, secret):
    timestep = 30
    T0 = 0
    token_shared_secret = f"{user}{secret}"
    totp_password = TOTP(token_shared_secret, 10, T0, timestep).zfill(10)


    auth_string = f"{user}:{totp_password}"
    auth_header = f"Basic {base64.b64encode(auth_string.encode()).decode()}"
    data = {
        'key': 'data',
    }

    headers = {
        "Authorization": auth_header,
        "Content-Type": "application/json"
    }

    #payload
    response = requests.post(url, headers=headers, json=data)

    if response.status_code == 200:
        print("Success:", response.json())
    else:
        print("Error:", response.status_code, response.text)


if __name__ == "__main__":
    user = 'put uuid here'
    url = 'put url endpoint here'
    secret = 'put secret here'
    access_api(user=user, url=url, secret=secret)