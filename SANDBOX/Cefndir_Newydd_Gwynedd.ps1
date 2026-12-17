$Url = "https://systemau.cyngor.gwynedd.llyw.cymru/Desgfwrdd/Desktop_Backgrounds/Cyngor_Gwynedd/Cefndir.png"
$Path = "C:\Windows\Wallpaper\Cefndir.png"

try {
    New-Item -Path (Split-Path $Path -Parent) -ItemType Directory -Force | Out-Null
    Invoke-WebRequest -Uri $Url -OutFile $Path -UseBasicParsing -ErrorAction Stop
    exit 0
}
catch {
    exit 1
}