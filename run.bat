@echo off
REM VulnSight - one-click start on Windows 11
IF NOT EXIST .venv (
  py -3.12 -m venv .venv
  call .venv\Scripts\activate
  pip install -r requirements.txt
) ELSE (
  call .venv\Scripts\activate
  pip install -q -r requirements.txt
)
IF NOT EXIST instance\vulnsight.db (
  echo First run: generating 10,000 assets, 5,000 vulnerabilities and 500,000 findings - about a minute...
  flask --app app seed-demo
)
REM Waitress serves the app; it prints the address to open (http://127.0.0.1:5000)
python app.py
