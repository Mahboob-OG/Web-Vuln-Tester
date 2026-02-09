from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin


def directory_scan(session, base_url, wordlist, workers):
    results = []

    with open(wordlist, "r") as f:
        paths = f.read().splitlines()

    def probe(path):
        url = urljoin(base_url + "/", path)
        r = session.get(url, timeout=5)
        if r.status_code in [200, 301, 302, 403]:
            return url, r.status_code
        return None

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(probe, p) for p in paths]

        for future in as_completed(futures):
            res = future.result()
            if res:
                results.append({
                    "url": res[0],
                    "status": res[1]
                })

    return results
