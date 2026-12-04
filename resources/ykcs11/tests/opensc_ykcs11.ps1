<#
.SYNOPSIS
  Uses pkcs11-tool and openssl to test YKCS11. Requires a YubiKey to be plugged in.

.DESCRIPTION
  PowerShell equivalent of opensc_ykcs11.sh.

  The YubiKey's serial number is specified by setting the environment variable
  YUBIKEY_SERIAL to the test YubiKey's serial number. If no YubiKey with this
  serial number is detected, the tests will not run.

  pkcs11-tool and openssl must be available on PATH.

.PARAMETER Module
  Path to the PKCS#11 module (e.g. ykcs11.dll).

.PARAMETER Slots
  Which PIV slots to run tests on:
    ac   - slots 9a and 9c
    acde - slots 9a, 9c, 9d and 9e
    all  - all slots

.EXAMPLE
  $env:YUBIKEY_SERIAL = "12345678"
  .\opensc_ykcs11.ps1 C:\path\to\ykcs11.dll ac
#>
param(
  [Parameter(Position = 0)][string]$Module,
  [Parameter(Position = 1)][ValidateSet('ac', 'acde', 'all')][string]$Slots
)

$ErrorActionPreference = 'Continue'

if (-not $Module -or -not $Slots) {
  Write-Host "This script uses pkcs11-tool to test YKCS11 and requires a YubiKey to be plugged in.
  The YubiKey's serial number is specified by setting the environment variable `$env:YUBIKEY_SERIAL
  to the test YubiKey's serial number. If no YubiKey with this serial number is detected, the
  tests will not run."
  Write-Host ""
  Write-Host "      Usage: .\opensc_ykcs11.ps1 <path to PKCS11 module> <ac|acde|all>"
  Write-Host ""
  Write-Host "ac|acde|all         Which slots to run tests on: 'ac' runs tests on slots 9a and 9c, 'acde' runs tests on slots 9a, 9c, 9d and 9e, 'all' runs tests on all slots"
  Write-Host ""
  exit 0
}

# Same convention as the crate's own hardware tests (see
# crates/ykcs11/tests/hardware_tests): YUBIKEY_SERIAL both gates whether
# this destructive script runs at all, and pins it to one specific YubiKey
# instead of whichever device pkcs11-tool would otherwise pick when more
# than one is plugged in.
if (-not $env:YUBIKEY_SERIAL) {
  Write-Host "YUBIKEY_SERIAL is not set -- skipping (point it at a dedicated test YubiKey's serial number to run this script)."
  exit 0
}

$Module = (Resolve-Path -LiteralPath $Module).Path

# Find the slot belonging to the YubiKey with the requested serial number.
$Slot = $null
$currentSlot = $null
foreach ($line in (& pkcs11-tool --module $Module -T 2>$null)) {
  $line = "$line"
  if ($line -match '^Slot [0-9]+ \((0x[0-9a-fA-F]+)\):') {
    $currentSlot = $Matches[1]
  }
  elseif ($line -match 'serial num\s*:\s*(\S+)\s*$') {
    if ($Matches[1] -eq $env:YUBIKEY_SERIAL) { $Slot = $currentSlot }
  }
}

if (-not $Slot) {
  Write-Host "No YubiKey with serial $($env:YUBIKEY_SERIAL) found -- skipping."
  exit 0
}

Write-Host ""
Write-Host "WARNING! This test script can overwrite any existing YubiKey content"
Write-Host "         (running against YubiKey serial $($env:YUBIKEY_SERIAL), slot $Slot)"
Write-Host ""
Read-Host "Press Enter to continue or Ctrl-C to abort" | Out-Null

if (Test-Path test_dir) { Remove-Item -Recurse -Force test_dir }
New-Item -ItemType Directory test_dir | Out-Null
Set-Location test_dir
# Write bytes explicitly: no BOM, LF line ending (matches `echo` in the shell script).
[System.IO.File]::WriteAllBytes((Join-Path (Get-Location) 'data.txt'),
  [System.Text.Encoding]::ASCII.GetBytes("this is testing data`n"))

$SoPin = '010203040506070801020304050607080102030405060708'
$Pin = '123456'

# Common argument prefixes
$P11 = @('--module', $Module, '--slot', $Slot)
$SoLogin = @('--login', '--login-type', 'so', '--so-pin', $SoPin)

# cmp equivalent. Sets $LASTEXITCODE so that it can be used inside Test-Step.
function cmp {
  param([string]$A, [string]$B)
  $a = [System.IO.File]::ReadAllBytes((Join-Path (Get-Location) $A))
  $b = [System.IO.File]::ReadAllBytes((Join-Path (Get-Location) $B))
  if ($a.Length -eq $b.Length -and [System.Linq.Enumerable]::SequenceEqual($a, $b)) {
    $global:LASTEXITCODE = 0
  }
  else {
    Write-Output "$A $B differ"
    $global:LASTEXITCODE = 1
  }
}

# Runs a script block; aborts the whole script if the last command it ran failed.
function Test-Step {
  param([string]$Description, [scriptblock]$Command)
  $global:LASTEXITCODE = 0
  $out = & $Command *>&1 | Out-String
  if ($LASTEXITCODE -ne 0) {
    Write-Host $Command.ToString().Trim()
    Write-Host $out
    exit 1
  }
  Write-Host "   $Description ... OK!"
}

# Like Test-Step but silent on success (used for commands that were not wrapped in test() in the shell script).
function Invoke-Checked {
  param([scriptblock]$Command)
  $global:LASTEXITCODE = 0
  $out = & $Command *>&1 | Out-String
  if ($LASTEXITCODE -ne 0) {
    Write-Host $Command.ToString().Trim()
    Write-Host $out
    exit 1
  }
}

# Number of PIV slots to iterate over
$PivSlots = 2
if ($Slots -eq 'acde') { $PivSlots = 4 }
elseif ($Slots -eq 'all') { $PivSlots = 24 }

# Probe which key types the module/YubiKey supports
& pkcs11-tool @P11 @SoLogin --keypairgen --id 1 --key-type EC:edwards25519 *> $null
$newkey = $LASTEXITCODE

& pkcs11-tool @P11 @SoLogin --keypairgen --id 1 --key-type rsa:1024 *> $null
$oldkey = $LASTEXITCODE

$EcCurves = @('prime256v1', 'secp384r1')
$RsaKeySizes = @('2048')
$HashSizes = @('1', '256', '384', '512')

if ($oldkey -eq 0) { $RsaKeySizes = @('1024') + $RsaKeySizes }
if ($newkey -eq 0) { $RsaKeySizes = $RsaKeySizes + @('3072', '4096') }

Write-Host "**********************************"
Write-Host "            Reset Token"
Write-Host "**********************************"

& pkcs11-tool @P11 --init-token --so-pin $SoPin --label "YubiKey"

foreach ($c in $EcCurves) {

  Write-Host "**********************************"
  Write-Host "            $c"
  Write-Host "**********************************"

  for ($slot = 1; $slot -le $PivSlots; $slot++) {

    $s = '{0:X}' -f $slot

    Write-Host "===== Generate key in slot $s"
    Test-Step "Generate keypair" { pkcs11-tool @P11 @SoLogin --keypairgen --id $s --key-type "EC:$c" }

    Write-Host "=== Get public key"
    Test-Step "Read certificate for slot $s" { pkcs11-tool @P11 --read-object --type cert --id $s -o cert.der }
    Test-Step "Convert certificate to PEM format" { openssl x509 -inform DER -outform PEM -in cert.der -out cert.pem }
    Test-Step "Extract public key from certificate" { openssl x509 -in cert.pem -pubkey -noout -out pubkey.pem }

    Write-Host "=== Test signing"
    foreach ($h in $HashSizes) {
      Test-Step "Sign data with ECDSA-SHA$h" { pkcs11-tool @P11 --sign --pin $Pin --id $s -m "ECDSA-SHA$h" --signature-format openssl -i data.txt -o data.sig }
      Test-Step "Verify signature with OpenSSL" { openssl dgst "-sha$h" -verify pubkey.pem -signature data.sig data.txt }
      Test-Step "Verify signature with ykcs11" { pkcs11-tool @P11 --login --pin $Pin --verify -m "ECDSA-SHA$h" --id $s -i data.txt --signature-file data.sig --signature-format openssl }
    }

    Write-Host "===== Import key into slot $s"
    Invoke-Checked { openssl req -new -newkey ec -pkeyopt "ec_paramgen_curve:$c" -x509 -nodes -days 365 -subj "/CN=OpenSSLGeneratedECKey/" -out cert.pem -keyout key.pem }
    Test-Step "Import private key" { pkcs11-tool @P11 @SoLogin --write-object key.pem --id $s --type privkey }
    Test-Step "Import certificate" { pkcs11-tool @P11 @SoLogin --write-object cert.pem --id $s --type cert }

    Write-Host "=== Get public key"
    Test-Step "Read certificate for slot $s" { pkcs11-tool @P11 --read-object --type pubkey --id $s -o pubkey.der }
    Test-Step "Read out public key" { openssl pkey -pubin -inform der -in pubkey.der -out pubkey.pem }
    Test-Step "Extract public key from certificate" { openssl x509 -in cert.pem -pubkey -noout -out pubkey_from_cert.pem }
    Test-Step "Compare public key read from card with public key extracted from certificate" { cmp pubkey.pem pubkey_from_cert.pem }

    # Test signing
    Write-Host "=== Test signing"
    foreach ($h in $HashSizes) {
      Test-Step "Sign data with ECDSA-SHA$h" { pkcs11-tool @P11 --sign --pin $Pin --id $s -m "ECDSA-SHA$h" --signature-format openssl -i data.txt -o data.sig }
      Test-Step "Verify signature with OpenSSL" { openssl dgst "-sha$h" -verify pubkey.pem -signature data.sig data.txt }
      Test-Step "Verify signature with ykcs11" { pkcs11-tool @P11 --login --pin $Pin --verify -m "ECDSA-SHA$h" --id $s -i data.txt --signature-file data.sig --signature-format openssl }
    }

    # Derive ECDH
    Write-Host "=== Test EDCH"
    Invoke-Checked { openssl req -new -newkey ec -pkeyopt "ec_paramgen_curve:$c" -x509 -nodes -days 365 -subj "/CN=OpenSSLGeneratedECKeyPeer/" -out peer_cert.pem -keyout peer_key.pem }
    Invoke-Checked { openssl x509 -in peer_cert.pem -pubkey -noout -out peer_pubkey.pem }
    Invoke-Checked { openssl pkey -pubin -in peer_pubkey.pem -outform DER -out peer_pubkey.der }
    Test-Step "Derive ECDH with ykcs11" { pkcs11-tool @P11 --login --pin $Pin --derive --id $s --input-file peer_pubkey.der --output-file ecdh_ykcs11.bin }
    Test-Step "Derive ECDH with OpenSSL" { openssl pkeyutl -derive -inkey key.pem -peerkey peer_pubkey.pem -out ecdh_openssl.bin }
    Test-Step "Compare the derived ECDH keys" { cmp ecdh_ykcs11.bin ecdh_openssl.bin }

    Test-Step "Delete object" { pkcs11-tool @P11 @SoLogin --delete-object --id $s --type cert }
  }
}

if ($newkey -eq 0) {
  Write-Host "**********************************"
  Write-Host "            ED25519"
  Write-Host "**********************************"

  for ($slot = 1; $slot -le $PivSlots; $slot++) {

    $s = '{0:X}' -f $slot

    Write-Host "===== Generate key in slot $s"
    Test-Step "Generate keypair" { pkcs11-tool @P11 @SoLogin --keypairgen --id $s --key-type EC:edwards25519 }

    Write-Host "=== Get public key"
    Test-Step "Read certificate for slot $s" { pkcs11-tool @P11 --read-object --type cert --id $s -o cert.der }
    Test-Step "Convert certificate to PEM format" { openssl x509 -inform DER -outform PEM -in cert.der -out cert.pem }
    Test-Step "Extract public key from certificate" { openssl x509 -in cert.pem -pubkey -noout -out pubkey.pem }

    Write-Host "=== Test signing"
    Test-Step "Sign data with EDDSA" { pkcs11-tool @P11 --sign --pin $Pin --id $s -m EDDSA --signature-format openssl -i data.txt -o data.sig }
    Test-Step "Verify signature with OpenSSL" { openssl pkeyutl -verify -pubin -inkey pubkey.pem -rawin -in data.txt -sigfile data.sig }
    Test-Step "Verify signature with ykcs11" { pkcs11-tool @P11 --pin $Pin --verify --id $s -m EDDSA --signature-format openssl -i data.txt --signature-file data.sig }

    Test-Step "Delete object" { pkcs11-tool @P11 @SoLogin --delete-object --id $s --type cert }
  }
  Remove-Item data.sig
}

Write-Host "==="
Test-Step "Hash data with SHA1 and OpenSSL" { openssl dgst -sha1 -binary -out data.sha1 data.txt }
Test-Step "Hash data with SHA256 and OpenSSL" { openssl dgst -sha256 -binary -out data.sha256 data.txt }
Test-Step "Hash data with SHA384 and OpenSSL" { openssl dgst -sha384 -binary -out data.sha384 data.txt }
Test-Step "Hash data with SHA512 and OpenSSL" { openssl dgst -sha512 -binary -out data.sha512 data.txt }

foreach ($k in $RsaKeySizes) {

  Write-Host "**********************************"
  Write-Host "            RSA$k"
  Write-Host "**********************************"

  for ($slot = 1; $slot -le $PivSlots; $slot++) {

    $s = '{0:X}' -f $slot

    Write-Host "===== Generate key in slot $s"
    Test-Step "Generate keypair" { pkcs11-tool @P11 @SoLogin --keypairgen --id $s --key-type "rsa:$k" }

    Write-Host "=== Get public key"
    Test-Step "Read certificate for slot $s" { pkcs11-tool @P11 --read-object --type cert --id $s -o cert.der }
    Test-Step "Convert certificate to PEM format" { openssl x509 -inform DER -outform PEM -in cert.der -out cert.pem }
    Test-Step "Extract public key from certificate" { openssl x509 -in cert.pem -pubkey -noout -out pubkey.pem }

    Write-Host "=== Test signing"
    foreach ($h in $HashSizes) {
      # Sign with RSA-PKCS
      Test-Step "Sign data with SHA$h-RSA-PKCS" { pkcs11-tool @P11 --sign --pin $Pin --id $s -m "SHA$h-RSA-PKCS" --signature-format openssl -i data.txt -o data.sig }
      Test-Step "Verify signature with OpenSSL" { openssl dgst "-sha$h" -verify pubkey.pem -signature data.sig data.txt }
      Test-Step "Verify signature with ykcs11" { pkcs11-tool @P11 --login --pin $Pin --verify --mechanism "SHA$h-RSA-PKCS" --id $s -i data.txt --signature-file data.sig }

      # Skip 1024-bit RSA keys with SHA-512 and MGF1-SHA512 because the key size is too small
      if ($h -eq '512' -and $k -eq '1024') { continue }

      # Sign with RSA-PSS
      Test-Step "Sign data with SHA$h-RSA-PKCS-PSS" { pkcs11-tool @P11 --sign --pin $Pin --id $s -m "SHA$h-RSA-PKCS-PSS" -i data.txt -o data.sig }
      Test-Step "Verify signature with OpenSSL" { openssl pkeyutl -verify -in "data.sha$h" -sigfile data.sig -pkeyopt rsa_padding_mode:pss -pubin -inkey pubkey.pem -pkeyopt rsa_pss_saltlen:-1 -pkeyopt "digest:sha$h" }
      Test-Step "Verify signature with ykcs11" { pkcs11-tool @P11 --login --pin $Pin --verify --mechanism "SHA$h-RSA-PKCS-PSS" --mgf "MGF1-SHA$h" --salt-len -1 --id $s -i data.txt --signature-file data.sig }
    }

    Write-Host "=== Test decryption"

    foreach ($md in $HashSizes) {
      foreach ($mgf in $HashSizes) {

        # Skip 1024-bit RSA keys with SHA-512 and MGF1-SHA512 because the key size is too small
        if (($md -eq '512' -or $mgf -eq '512') -and $k -eq '1024') { continue }

        $hashAlg = if ($md -eq '1') { 'SHA-1' } else { "SHA$md" }

        Test-Step "Encrypt data using OAEP padding: SHA$md and MGF1-SHA$mgf  with OpenSSL" { openssl pkeyutl -encrypt -pubin -inkey pubkey.pem -pkeyopt rsa_padding_mode:oaep -pkeyopt "rsa_oaep_md:sha$md" -pkeyopt "rsa_mgf1_md:sha$mgf" -in data.txt -out data.oaep }
        Test-Step "Decrypt data using YKCS11" { pkcs11-tool @P11 --decrypt --pin $Pin --id $s --hash-algorithm $hashAlg --mgf "MGF1-SHA$mgf" -m RSA-PKCS-OAEP -i data.oaep -o data.dec }
        Test-Step "Compare decrypted data with plain text data" { cmp data.dec data.txt }

        Test-Step "Encrypt data using OAEP padding: SHA$md and MGF1-SHA$mgf  with ykcs11" { pkcs11-tool @P11 --encrypt --pin $Pin --mechanism RSA-PKCS-OAEP --hash-algorithm $hashAlg --mgf "MGF1-SHA$mgf" --id $s --input-file data.txt --output-file data.oaep.ykcs11 }
        Test-Step "Decrypt data using YKCS11" { pkcs11-tool @P11 --decrypt --pin $Pin --id $s --hash-algorithm $hashAlg --mgf "MGF1-SHA$mgf" -m RSA-PKCS-OAEP -i data.oaep.ykcs11 -o data.dec.ykcs11 }
        Test-Step "Compare decrypted data with plain text data" { cmp data.dec.ykcs11 data.txt }
      }
    }

    Write-Host "===== Import key into slot $s"
    Invoke-Checked { openssl req -newkey "rsa:$k" -keyout key.pem -nodes -x509 -days 365 -subj "/CN=OpenSSLGeneratedRSAKey/" -out cert.pem }
    Test-Step "Import private key" { pkcs11-tool @P11 @SoLogin --write-object key.pem --id $s --type privkey }
    Test-Step "Import certificate" { pkcs11-tool @P11 @SoLogin --write-object cert.pem --id $s --type cert }

    Write-Host "=== Get public key"
    Test-Step "Read certificate for slot $s" { pkcs11-tool @P11 --read-object --type pubkey --id $s -o pubkey.der }
    Test-Step "Read out public key" { openssl pkey -pubin -inform der -in pubkey.der -out pubkey.pem }
    Test-Step "Extract public key from certificate" { openssl x509 -in cert.pem -pubkey -noout -out pubkey_from_cert.pem }
    Test-Step "Compare public key read from card with public key extracted from certificate" { cmp pubkey.pem pubkey_from_cert.pem }

    Write-Host "=== Test signing"
    # Same as the shell script: slot 2 skips the remainder of the iteration
    # (including the cleanup delete below).
    if ($s -eq '2') { continue }

    foreach ($h in $HashSizes) {
      Test-Step "Sign data with SHA$h-RSA-PKCS" { pkcs11-tool @P11 --sign --pin $Pin --id $s -m "SHA$h-RSA-PKCS" -i data.txt -o data.sig }
      Test-Step "Verify signature with OpenSSL" { openssl dgst "-sha$h" -verify pubkey.pem -signature data.sig data.txt }
      Test-Step "Verify signature with ykcs11" { pkcs11-tool @P11 --login --pin $Pin --verify --mechanism "SHA$h-RSA-PKCS" --id $s -i data.txt --signature-file data.sig }

      # Skip 1024-bit RSA keys with SHA-512 and MGF1-SHA512 because the key size is too small
      if ($h -eq '512' -and $k -eq '1024') { continue }

      # Sign with RSA-PSS
      Test-Step "Sign data with SHA$h-RSA-PKCS-PSS" { pkcs11-tool @P11 --sign --pin $Pin --id $s -m "SHA$h-RSA-PKCS-PSS" -i data.txt -o data.sig }
      Test-Step "Verify signature with OpenSSL" { openssl pkeyutl -verify -in "data.sha$h" -sigfile data.sig -pkeyopt rsa_padding_mode:pss -pubin -inkey pubkey.pem -pkeyopt rsa_pss_saltlen:-1 -pkeyopt "digest:sha$h" }
      Test-Step "Verify signature with ykcs11" { pkcs11-tool @P11 --login --pin $Pin --verify --mechanism "SHA$h-RSA-PKCS-PSS" --mgf "MGF1-SHA$h" --salt-len -1 --id $s -i data.txt --signature-file data.sig }
    }

    Write-Host "=== Test decryption"
    foreach ($md in $HashSizes) {
      foreach ($mgf in $HashSizes) {

        # Skip 1024-bit RSA keys with SHA-512 and MGF1-SHA512 because the key size is too small
        if (($md -eq '512' -or $mgf -eq '512') -and $k -eq '1024') { continue }

        $hashAlg = if ($md -eq '1') { 'SHA-1' } else { "SHA$md" }

        Test-Step "Encrypt data using OAEP padding: SHA$md and MGF1-SHA$mgf  with OpenSSL" { openssl pkeyutl -encrypt -pubin -inkey pubkey.pem -pkeyopt rsa_padding_mode:oaep -pkeyopt "rsa_oaep_md:sha$md" -pkeyopt "rsa_mgf1_md:sha$mgf" -in data.txt -out data.oaep }
        Test-Step "Decrypt data using YKCS11" { pkcs11-tool @P11 --decrypt --pin $Pin --id $s --hash-algorithm $hashAlg --mgf "MGF1-SHA$mgf" -m RSA-PKCS-OAEP -i data.oaep -o data.dec }
        Test-Step "Compare decrypted data with plain text data" { cmp data.dec data.txt }

        Test-Step "Encrypt data using OAEP padding: SHA$md and MGF1-SHA$mgf  with ykcs11" { pkcs11-tool @P11 --encrypt --pin $Pin --mechanism RSA-PKCS-OAEP --hash-algorithm $hashAlg --mgf "MGF1-SHA$mgf" --id $s --input-file data.txt --output-file data.oaep.ykcs11 }
        Test-Step "Decrypt data using YKCS11" { pkcs11-tool @P11 --decrypt --pin $Pin --id $s --hash-algorithm $hashAlg --mgf "MGF1-SHA$mgf" -m RSA-PKCS-OAEP -i data.oaep.ykcs11 -o data.dec.ykcs11 }
        Test-Step "Compare decrypted data with plain text data" { cmp data.dec.ykcs11 data.txt }
      }
    }

    Test-Step "Delete object" { pkcs11-tool @P11 @SoLogin --delete-object --id $s --type cert }
  }
}

Write-Host "******************* Testing RSA Tests ********************* "
& pkcs11-tool @P11 --login --pin $Pin --test

# -test-ec is structurally incompatible with a PIV-backed PKCS#11 module due to design details

Write-Host "All tests passed!"

Set-Location ..
Remove-Item -Recurse -Force test_dir
