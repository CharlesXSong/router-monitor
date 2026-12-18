# /// script
# requires-python = ">=3.10"
# dependencies = ["pywin32"]
# ///
"""Create Start Menu shortcut for router-monitor (run once)."""
import os

import win32com.client

LNK = os.path.expandvars(
    r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\router-monitor.lnk")

shell = win32com.client.Dispatch("WScript.Shell")
s = shell.CreateShortcut(LNK)
s.TargetPath = r"C:\Python312\pythonw.exe"
s.Arguments = r'"E:\_git\router-monitor\main.py"'
s.WorkingDirectory = r"E:\_git\router-monitor"
s.IconLocation = r"E:\_git\router-monitor\assets\icon.ico,0"
s.Description = "JARVIS-style LAN device monitor"
s.Save()
print("saved:", LNK)
