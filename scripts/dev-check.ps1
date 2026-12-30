$ErrorActionPreference = "Stop"
python --version
python -m compileall core modules api
python -m pytest tests -q
