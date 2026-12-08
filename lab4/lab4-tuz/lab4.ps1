$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root
Get-Process openssl -ErrorAction SilentlyContinue | Stop-Process -Force

$openssl = Get-Command openssl -ErrorAction SilentlyContinue
if (-not $openssl) {
    $candidates = @(
        "C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
        "C:\Program Files\OpenSSL\bin\openssl.exe",
        "C:\Program Files\Git\usr\bin\openssl.exe"
    )
    $openssl = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $openssl) {
    throw "openssl не найден. Для варианта 11 нужен openssl: корень и промежуточный CA ECDSA P-256, сервер ECDSA P-384, OCSP и CRL."
}
if ($openssl -is [System.Management.Automation.CommandInfo]) {
    $openssl = $openssl.Source
}

function Invoke-OpenSsl {
    Write-Host "> openssl $($args -join ' ')"
    & $openssl @args
    if ($LASTEXITCODE -ne 0) { throw "openssl завершился с кодом $LASTEXITCODE" }
}

Remove-Item -Recurse -Force ca, out -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force ca\newcerts, out | Out-Null
$utf8 = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllText("$root\ca\index.txt", "", $utf8)
[System.IO.File]::WriteAllText("$root\ca\index.txt.attr", "unique_subject = no`n", $utf8)
[System.IO.File]::WriteAllText("$root\ca\serial", "1000`n", $utf8)
[System.IO.File]::WriteAllText("$root\ca\crlnumber", "1000`n", $utf8)

@"
[ ca ]
default_ca = CA_default

[ CA_default ]
dir = ./ca
database = `$dir/index.txt
new_certs_dir = `$dir/newcerts
certificate = `$dir/cacert.pem
serial = `$dir/serial
crlnumber = `$dir/crlnumber
private_key = `$dir/cakey.pem
default_md = sha256
default_days = 365
default_crl_days = 30
policy = policy_any
copy_extensions = copy
unique_subject = no

[ policy_any ]
commonName = supplied

[ req ]
prompt = no
distinguished_name = dn

[ dn ]

[ v3_root ]
basicConstraints = critical,CA:true
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always

[ v3_inter ]
basicConstraints = critical,CA:true,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always

[ v3_server ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always

[ v3_extra ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:extra.localhost
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
"@ | Set-Content -Encoding ascii openssl.cnf

Write-Host "== Корень ECDSA P-256 =="
Invoke-OpenSsl ecparam -name prime256v1 -genkey -noout -out ca\root.key
Invoke-OpenSsl req -new -x509 -key ca\root.key -out ca\root.crt -days 3650 -subj "/CN=KMZI Root" -config openssl.cnf -extensions v3_root

Write-Host "== Промежуточный CA ECDSA P-256 =="
Invoke-OpenSsl ecparam -name prime256v1 -genkey -noout -out ca\inter.key
Invoke-OpenSsl req -new -key ca\inter.key -out ca\inter.csr -subj "/CN=KMZI Intermediate"
Copy-Item ca\root.crt ca\cacert.pem
Copy-Item ca\root.key ca\cakey.pem
Invoke-OpenSsl ca -batch -config openssl.cnf -extensions v3_inter -in ca\inter.csr -out ca\inter.crt -days 1825

Write-Host "== Сервер ECDSA P-384 =="
Invoke-OpenSsl ecparam -name secp384r1 -genkey -noout -out out\server.key
Invoke-OpenSsl req -new -key out\server.key -out out\server.csr -subj /CN=localhost
Copy-Item ca\inter.crt ca\cacert.pem
Copy-Item ca\inter.key ca\cakey.pem
Invoke-OpenSsl ca -batch -config openssl.cnf -extensions v3_server -in out\server.csr -out out\server.crt
Get-Content ca\root.crt, ca\inter.crt, out\server.crt | Set-Content out\fullchain.pem

Write-Host "== Отдельный лист для отзыва =="
Invoke-OpenSsl ecparam -name secp384r1 -genkey -noout -out out\extra.key
Invoke-OpenSsl req -new -key out\extra.key -out out\extra.csr -subj /CN=extra.localhost
Invoke-OpenSsl ca -batch -config openssl.cnf -extensions v3_extra -in out\extra.csr -out out\extra.crt

Write-Host "== Поля сертификатов =="
Invoke-OpenSsl x509 -in ca\root.crt -noout -subject -issuer
Invoke-OpenSsl x509 -in ca\inter.crt -noout -subject -issuer
Invoke-OpenSsl x509 -in out\server.crt -noout -subject -issuer -ext "subjectAltName,extendedKeyUsage,basicConstraints"

Write-Host "== Цепочка =="
Invoke-OpenSsl verify -CAfile ca\root.crt -untrusted ca\inter.crt out\server.crt

Write-Host "== CRL до отзыва =="
Invoke-OpenSsl ca -batch -config openssl.cnf -gencrl -out out\before.crl

Write-Host "== OCSP good =="
$good = Start-Process -FilePath $openssl -ArgumentList @("ocsp","-index","ca\index.txt","-port","2560","-rsigner","ca\inter.crt","-rkey","ca\inter.key","-CA","ca\inter.crt") -WorkingDirectory $root -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 1
Invoke-OpenSsl ocsp -issuer ca\inter.crt -cert out\extra.crt -url http://localhost:2560 -CAfile ca\root.crt -no_nonce
Stop-Process -Id $good.Id -Force
Start-Sleep -Seconds 1

Write-Host "== Отзыв extra.crt и CRL =="
Invoke-OpenSsl ca -batch -config openssl.cnf -revoke out\extra.crt
Invoke-OpenSsl ca -batch -config openssl.cnf -gencrl -out out\revoked.crl
Write-Host "> openssl verify -crl_check (ожидается revoked)"
& $openssl verify -CAfile ca\root.crt -untrusted ca\inter.crt -CRLfile out\revoked.crl -crl_check out\extra.crt
if ($LASTEXITCODE -eq 0) { throw "отозванный сертификат не должен проходить проверку" }

Write-Host "== OCSP revoked =="
$revoked = Start-Process -FilePath $openssl -ArgumentList @("ocsp","-index","ca\index.txt","-port","2560","-rsigner","ca\inter.crt","-rkey","ca\inter.key","-CA","ca\inter.crt") -WorkingDirectory $root -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 1
Invoke-OpenSsl ocsp -issuer ca\inter.crt -cert out\extra.crt -url http://localhost:2560 -CAfile ca\root.crt -no_nonce
Stop-Process -Id $revoked.Id -Force

@"
server {
    listen 8443 ssl;
    server_name localhost;
    ssl_certificate     out/fullchain.pem;
    ssl_certificate_key out/server.key;
    ssl_protocols TLSv1.3;
    ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;
    ssl_ecdh_curve secp384r1;
    location / { return 200 "ok`n"; }
}
"@ | Set-Content -Encoding ascii nginx.conf

Write-Host "Готово. nginx.conf лежит рядом: группа P-384, шифр TLS_AES_128_GCM_SHA256."
Write-Host "Захват tshark и curl в этой среде не запускались: нужны nginx и tshark."
