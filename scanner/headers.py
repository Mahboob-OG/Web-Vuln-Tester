SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Strict-Transport-Security",
    "Referrer-Policy"
]


def check_security_headers(response):
    missing = []

    for header in SECURITY_HEADERS:
        if header not in response.headers:
            missing.append(header)

    return missing
