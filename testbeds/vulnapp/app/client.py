import requests


def fetch_rates(url, proxy=None):
    proxies = {"https": proxy} if proxy else None
    return requests.get(url, proxies=proxies, timeout=10).json()
