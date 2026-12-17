Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force

# Create working folder
New-Item -Path "C:\TG\BIOS_SecureBoot" -ItemType Directory -Force | Out-Null

# Create CSV
@"
Name,Value
CSM,Disabled
Secure Boot,Enabled
SecureBoot,Enable
"@ | Out-File "C:\TG\BIOS_SecureBoot\Settings_CSV_SecureBoot.csv" -Encoding UTF8 -Force

# Download script
Invoke-WebRequest "https://raw.githubusercontent.com/ConfigJon/Firmware-Management/master/Lenovo/Manage-LenovoBiosSettings.ps1" `
    -OutFile "C:\TG\BIOS_SecureBoot\Manage-LenovoBiosSettings.ps1" `
    -UseBasicParsing

$ScriptPath = "C:\TG\BIOS_SecureBoot\Manage-LenovoBiosSettings.ps1"
$CsvPath = "C:\TG\BIOS_SecureBoot\Settings_CSV_SecureBoot.csv"

$Passwords = @(
    "cg679114cg",
    "milamber1"
)

$SuccessPassword = $null
$FailedPasswords = @()

foreach ($Password in $Passwords) {
    try {
        $Result = & $ScriptPath -SetSettings -CsvPath $CsvPath -SupervisorPassword $Password 2>&1

        if ($Result -match "success|successful|completed") {
            $SuccessPassword = $Password
            break
        }
        else {
            $FailedPasswords += $Password
        }
    }
    catch {
        $FailedPasswords += $Password
    }
}

if ($SuccessPassword) {
    Write-Output "REMARKS: Successful BIOS password: $SuccessPassword."
}
else {
    Write-Output "REMARKS: No valid BIOS password found. Attempted passwords: $($Passwords -join ', ')"
}