# Detect the actual Desktop location
$Desktop = [Environment]::GetFolderPath("Desktop")

# Create the shortcut
$WshShell = New-Object -ComObject WScript.Shell

$Shortcut = $WshShell.CreateShortcut(
    (Join-Path $Desktop "VS Code TG.lnk")
)

$Shortcut.TargetPath = "C:\Program Files\Microsoft VS Code\Code.exe"

$Shortcut.Arguments = '--extensions-dir "C:\TG\vscode-extensions"'

$Shortcut.WorkingDirectory = "C:\Program Files\Microsoft VS Code"

$Shortcut.IconLocation = "C:\Program Files\Microsoft VS Code\Code.exe,0"

$Shortcut.WindowStyle = 1

$Shortcut.Save()

Write-Host "Shortcut created at: $(Join-Path $Desktop 'VS Code TG.lnk')"