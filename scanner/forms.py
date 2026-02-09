from bs4 import BeautifulSoup


def find_forms(html):
    soup = BeautifulSoup(html, "html.parser")
    return soup.find_all("form")
