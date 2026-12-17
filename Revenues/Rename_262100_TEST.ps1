$src = "C:\Program Files (x86)\MRI Software LLC\Revenues Rel26.2.0.0"
$dst = "C:\Program Files (x86)\MRI Software LLC\Revenues Rel26.2.0.0 - TEST"

if (Test-Path $src) {
    if (-not (Test-Path $dst)) {
        Copy-Item $src -Destination $dst -Recurse
        Write-Output "Copied successfully."
    } else {
        Write-Output "Sigio, ffolder Test yn boldoli yn barod."
    }
} else {
    Write-Output "Sgipio, ffolder ddim yn bodoli."
}