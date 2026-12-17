& "C:\Program Files\dotnet\dotnet.exe" --list-runtimes
& "C:\Program Files (x86)\dotnet\dotnet.exe" --list-runtimes

$paths = @("C:\Program Files", "C:\Program Files (x86)", "C:\ProgramData", "C:\inetpub")

Get-ChildItem $paths -Filter "*.runtimeconfig.json" -Recurse -ErrorAction SilentlyContinue |
Select-String -Pattern '"version"\s*:\s*"[68]\.' |
Select-Object Path,Line