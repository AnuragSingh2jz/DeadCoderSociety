#!/usr/bin/env pwsh
<#
.SYNOPSIS
LogSentinel-Pro Backend Setup for Windows
.DESCRIPTION
Automated installation and configuration for backend distribution
.EXAMPLE
.\setup.ps1
#>

Write-Host "================================================" -ForegroundColor Cyan
Write-Host "LogSentinel-Pro Backend Distribution Setup v3.0" -ForegroundColor Cyan
Write-Host "================================================" -ForegroundColor Cyan
Write-Host ""

$ErrorActionPreference = "Stop"

# Check Python installation
Write-Host "[1/5] Checking Python installation..." -ForegroundColor Yellow
try {
    $pythonVersion = python --version 2>&1
    Write-Host "✓ Found: $pythonVersion" -ForegroundColor Green
} catch {
    Write-Host "✗ Python not found. Please install Python 3.8+" -ForegroundColor Red
    exit 1
}

# Create virtual environment
Write-Host "[2/5] Creating virtual environment..." -ForegroundColor Yellow
if (Test-Path "venv") {
    Write-Host "  Virtual environment already exists (skipping)" -ForegroundColor Gray
} else {
    python -m venv venv
    Write-Host "✓ Virtual environment created" -ForegroundColor Green
}

# Activate virtual environment
Write-Host "[3/5] Activating virtual environment..." -ForegroundColor Yellow
& "venv\Scripts\Activate.ps1"
Write-Host "✓ Virtual environment activated" -ForegroundColor Green

# Install dependencies
Write-Host "[4/5] Installing dependencies..." -ForegroundColor Yellow
pip install --upgrade pip | Out-Null
pip install -r requirements.txt | Out-Null
Write-Host "✓ Dependencies installed" -ForegroundColor Green

# Verify installation
Write-Host "[5/5] Verifying installation..." -ForegroundColor Yellow
python -c "
import sys
modules = ['src.alert_manager', 'src.api_handler', 'src.database_manager', 'src.dashboard_backend']
for mod in modules:
    try:
        __import__(mod)
        print(f'✓ {mod} verified')
    except ImportError as e:
        print(f'✗ {mod} failed: {e}')
        sys.exit(1)
"

Write-Host ""
Write-Host "================================================" -ForegroundColor Green
Write-Host "Setup Complete!" -ForegroundColor Green
Write-Host "================================================" -ForegroundColor Green
Write-Host ""
Write-Host "Next steps:" -ForegroundColor Cyan
Write-Host "  1. Review configuration: docs/CONFIGURATION.md" -ForegroundColor White
Write-Host "  2. Run quick test: python scripts/quick_test.py" -ForegroundColor White
Write-Host "  3. Try demo: python scripts/demo.py" -ForegroundColor White
Write-Host ""

# Deactivate for now (user will activate when needed)
deactivate
