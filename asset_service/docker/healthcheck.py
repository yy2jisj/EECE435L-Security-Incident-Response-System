"""Container health check for Service 2.

An unauthenticated request to a protected route must be refused with 401. That
answer proves gunicorn, Flask and the authentication layer are running, without
needing a token or touching any data. Exit code 0 = healthy, 1 = unhealthy.
"""
import sys
import urllib.error
import urllib.request

URL = "http://127.0.0.1:5002/assets/AdamYahya"

try:
    urllib.request.urlopen(URL, timeout=2)
except urllib.error.HTTPError as error:
    sys.exit(0 if error.code == 401 else 1)
except OSError:
    sys.exit(1)
sys.exit(1)
