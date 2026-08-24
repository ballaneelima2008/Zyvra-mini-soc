import json


CONFIG_FILE = "config/settings.json"


def load_config():

    with open(CONFIG_FILE, "r") as file:

        config = json.load(file)

    return config