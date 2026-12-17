# Create local administrator account

$Username = "CGC1996"
$Password = ConvertTo-SecureString "M1l@mb3r1" -AsPlainText -Force

if (-not (Get-LocalUser -Name $Username -ErrorAction SilentlyContinue))
{
    New-LocalUser `
        -Name $Username `
        -Password $Password `
        -FullName "CGC1996" `
        -Description "Local Administrator Account"

    Add-LocalGroupMember -Group "Administrators" -Member $Username
}
else
{
    Add-LocalGroupMember -Group "Administrators" -Member $Username -ErrorAction SilentlyContinue
}

# Add printer for all users

rundll32 printui.dll,PrintUIEntry /ga /n "\\pencadlys-ps\Kiosk_GlanyDon"

Start-Sleep -Seconds 15

Restart-Service Spooler -Force

Start-Sleep -Seconds 15

# Set printer as default
$printer = Get-Printer | Where-Object {
    $_.Name -like "*Kiosk_GlanyDon*"
} | Select-Object -First 1

if ($printer) {
    rundll32 printui.dll,PrintUIEntry /y /n "$($printer.Name)"
}

exit 0