& "C:\Program Files\dotnet\dotnet.exe" --list-runtimes
& "C:\Program Files (x86)\dotnet\dotnet.exe" --list-runtimes

& "C:\Program Files (x86)\dotnet-core-uninstall\dotnet-core-uninstall.exe" remove 8.0.34 --runtime --x64 --yes
& "C:\Program Files (x86)\dotnet-core-uninstall\dotnet-core-uninstall.exe" remove 8.0.34 --runtime --x86 --yes
& "C:\Program Files (x86)\dotnet-core-uninstall\dotnet-core-uninstall.exe" remove 8.0.34 --aspnet-runtime --x64 --yes
& "C:\Program Files (x86)\dotnet-core-uninstall\dotnet-core-uninstall.exe" remove 8.0.34 --windows-desktop-runtime --x64 --yes
& "C:\Program Files (x86)\dotnet-core-uninstall\dotnet-core-uninstall.exe" remove 8.0.34 --windows-desktop-runtime --x86 --yes

& "C:\Program Files\dotnet\dotnet.exe" --list-runtimes
& "C:\Program Files (x86)\dotnet\dotnet.exe" --list-runtimes