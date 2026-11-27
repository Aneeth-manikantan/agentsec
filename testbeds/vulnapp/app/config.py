import yaml


def load_settings(path):
    with open(path) as f:
        # FullLoader on PyYAML < 5.4 allows arbitrary code execution (CVE-2020-14343).
        return yaml.load(f, Loader=yaml.FullLoader)
