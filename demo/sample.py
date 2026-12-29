"""Small benign fixture for trying the CLI without an AI model."""


def format_count(count):
    return f"Items: {count}"


message = format_count(3)
