def fingerprint(response):
    tech = []

    server = response.headers.get("Server")
    powered = response.headers.get("X-Powered-By")

    if server:
        tech.append(f"Server: {server}")
    if powered:
        tech.append(f"Powered-By: {powered}")

    return tech
