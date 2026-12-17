# 一键打包为单文件 Windows 绿色版 EXE（内置 UAC 自动提权）
$ErrorActionPreference = "Stop"

Set-Location $PSScriptRoot

pyinstaller --noconfirm --clean KNX_IP_Debug_Tool.spec

Write-Host "`n[完成] 输出文件: $PSScriptRoot\dist\KNX_IP_Debug_Tool.exe" -ForegroundColor Green
