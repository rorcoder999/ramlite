@echo off
rem Starts RamLite (RAM saver) in the tray. Add "--tray" to start hidden.
start "" pythonw "%~dp0ramlite.py" %*
