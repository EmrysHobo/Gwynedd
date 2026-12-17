$PasswordSettings = Get-WmiObject -Namespace root\wmi -Class Lenovo_BiosPasswordSettings
$PasswordSettings.PasswordState
$PasswordSet = Get-WmiObject -Namespace root\wmi -Class Lenovo_SetBiosPassword
$PasswordSet.SetBiosPassword("pap,milamber1,cg679114cg,ascii,us")

# Y rhai dwi di neud
# LAPH-PW03QGYX
# LAPPW03QH8G
# LAPH-PF3A9WFX