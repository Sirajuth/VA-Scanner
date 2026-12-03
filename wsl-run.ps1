param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Command)

$projectCommand = "cd '/mnt/d/01. MY FOLDER/PROJECT/VA-Scanner' && " + ($Command -join ' ')
$encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($projectCommand))

# Decode inside Ubuntu so PowerShell never parses command quotes or Docker args.
wsl.exe --exec bash -lc "echo $encoded | base64 -d | bash"