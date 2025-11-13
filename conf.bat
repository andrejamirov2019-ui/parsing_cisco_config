@echo off
call .\.venv\Scripts\activate.bat 2>nul
python ./switches.py
python ./core_mapping.py
python ./cisco_acl_report.py
pause