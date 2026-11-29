"""Read-only live smoke test for local UniTrack public homepage assets."""
from urllib.request import urlopen
from urllib.error import URLError
import sys

BASE_URL = "http://127.0.0.1:5000"
ASSETS = (
    ("/static/img/upbc-campus-enhanced.jpg", "image/jpeg", bytes.fromhex("ffd8ff")),
    ("/favicon.ico", "image/png", bytes.fromhex("89504e470d0a1a0a")),
)

def main():
    failed = False
    for path, expected_type, signature in ASSETS:
        try:
            with urlopen(BASE_URL + path, timeout=10) as response:
                ok = (response.status == 200
                      and response.headers.get_content_type() == expected_type
                      and response.read(len(signature)) == signature)
                print(f"{path}: {'PASS' if ok else 'FAIL'} (HTTP {response.status})")
                failed |= not ok
        except (URLError, TimeoutError, OSError) as exc:
            print(f"{path}: FAIL ({exc})")
            failed = True
    return int(failed)

if __name__ == "__main__":
    sys.exit(main())
