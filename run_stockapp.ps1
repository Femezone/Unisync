$secretsFile = Join-Path $PSScriptRoot ".streamlit\secrets.stockapp.toml"
& py -3.14 (Join-Path $PSScriptRoot "stockapp\prepare_stockapp_auth.py")
if ($LASTEXITCODE -ne 0) {
    exit 1
}

Set-Location (Join-Path $PSScriptRoot "stockapp")
& py -3.14 -m streamlit run stockapp.py --server.port 8501 --secrets.files $secretsFile
exit $LASTEXITCODE
