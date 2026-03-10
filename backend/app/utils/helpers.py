# app/utils/helpers.py
from flask import request

def get_client_ip():
    if request.headers.get("X-Forwarded-For"):
        return request.headers.get("X-Forwarded-For").split(",")[0]
    return request.remote_addr


def parse_user_agent():
    user_agent = request.headers.get("User-Agent", "")
    return user_agent
