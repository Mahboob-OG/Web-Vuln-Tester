import argparse
from utils.session import create_session
from scanner.headers import check_security_headers
from scanner.forms import find_forms
from scanner.tech_fingerprint import fingerprint
from bruteforce.directory import directory_scan


def main():
    parser = argparse.ArgumentParser(description="Web Vulnerability Tester")

    parser.add_argument("url")
    parser.add_argument("--wordlist", default="wordlists/common.txt")
    parser.add_argument("--workers", type=int, default=10)

    args = parser.parse_args()

    session = create_session()
    response = session.get(args.url, timeout=10)

    print("[+] Fingerprinting target")
    print(fingerprint(response))

    print("[+] Checking security headers")
    missing_headers = check_security_headers(response)
    print("Missing:", missing_headers)

    print("[+] Detecting forms")
    forms = find_forms(response.text)
    print(f"Forms found: {len(forms)}")

    print("[+] Directory brute force")
    found = directory_scan(
        session,
        args.url,
        args.wordlist,
        args.workers
    )

    for item in found:
        print(item)


if __name__ == "__main__":
    main()
