import os

# FIXED: the token comes from the environment (or a secret manager), never from source code.
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
