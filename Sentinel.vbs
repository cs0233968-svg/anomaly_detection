' Double-click to start Sentinel. Asks for Administrator once (packet capture needs it),
' then runs the launcher with no black windows.
Set sh = CreateObject("Shell.Application")
folder = CreateObject("Scripting.FileSystemObject").GetParentFolderName(WScript.ScriptFullName)
sh.ShellExecute "pythonw.exe", """" & folder & "\sentinel_launcher.pyw""", folder, "runas", 1
