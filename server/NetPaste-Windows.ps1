#Requires -Version 5.0

<#
.SYNOPSIS
    NetPaste - Network clipboard and file explorer utility
.DESCRIPTION
    Interactive console application for network clipboard operations and file explorer integration.
    Uses Write-Host for colored console output which is appropriate for this use case.
#>

[CmdletBinding()]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification='Interactive console application requires colored output for user experience')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification='Script-scoped variables used for cross-process communication')]
param(
    [int]$Port = 9999,
    [switch]$Child,
    [switch]$NoTray,
    [switch]$NoEncrypt
)

# Capture start time immediately after param block
$script:StartTime = Get-Date
Write-Host "[$(Get-Date -Format 'HH:mm:ss.fff')] NetPaste starting up..." -ForegroundColor Green

# Pairing storage (Windows AppData). One secret per paired client, keyed by client_id.
# Format: {"server_id": "...", "clients": [{"client_id", "secret" (hex), "paired", "ip"}]}
$script:PairingsFilePath = Join-Path $env:APPDATA "NetPaste\pairings.json"
# Pre-v2 single shared secret; no longer accepted, removed when pairings are cleared
$script:LegacySecretFilePath = Join-Path $env:APPDATA "NetPaste\secret.key"

function Protect-OwnerOnly {
    param([string]$Path)

    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRuleProtection($true, $false)
    $permission = New-Object System.Security.AccessControl.FileSystemAccessRule(
        [System.Security.Principal.WindowsIdentity]::GetCurrent().Name,
        "FullControl",
        "Allow"
    )
    $acl.SetAccessRule($permission)
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function ConvertTo-HexString {
    param([byte[]]$Bytes)
    return ([System.BitConverter]::ToString($Bytes) -replace '-', '').ToLowerInvariant()
}

function ConvertFrom-HexString {
    param([string]$Hex)
    $bytes = New-Object byte[] ($Hex.Length / 2)
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $bytes[$i] = [System.Convert]::ToByte($Hex.Substring($i * 2, 2), 16)
    }
    return ,$bytes
}

function Get-RandomHex {
    param([int]$ByteCount)
    $bytes = New-Object byte[] $ByteCount
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    return ConvertTo-HexString -Bytes $bytes
}

function Write-Pairings {
    param([hashtable]$Pairings)

    $dir = Split-Path $script:PairingsFilePath -Parent
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $json = ConvertTo-Json -InputObject @{
        server_id = $Pairings.server_id
        clients = @($Pairings.clients)
    } -Depth 4

    # Write a temp file next to the real one, restrict it before any secret goes in, then
    # swap it in, so a crash never leaves a truncated file and the secrets are never
    # written to a file without the owner-only ACL. A failure to set the ACL stops the write.
    $tempPath = "$($script:PairingsFilePath).$([System.Guid]::NewGuid().ToString('N')).tmp"
    try {
        [System.IO.File]::WriteAllBytes($tempPath, [byte[]]@())
        Protect-OwnerOnly -Path $tempPath
        [System.IO.File]::WriteAllText($tempPath, $json, (New-Object System.Text.UTF8Encoding($false)))
        if (Test-Path -LiteralPath $script:PairingsFilePath) {
            [System.IO.File]::Replace($tempPath, $script:PairingsFilePath, $null)
        }
        else {
            [System.IO.File]::Move($tempPath, $script:PairingsFilePath)
        }
    }
    finally {
        if (Test-Path -LiteralPath $tempPath) { Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue }
    }
    # Replace keeps the old file's ACL; set it again in case that one was never restricted
    Protect-OwnerOnly -Path $script:PairingsFilePath
}

function Read-Pairings {
    $serverId = $null
    $clients = New-Object System.Collections.ArrayList

    # A read or parse error throws: regenerating here would silently drop every pairing
    if (Test-Path -LiteralPath $script:PairingsFilePath) {
        $raw = Get-Content -LiteralPath $script:PairingsFilePath -Raw
        if ($raw -and $raw.Trim()) {
            $data = ConvertFrom-JsonObject -Json $raw
            $serverId = $data.server_id
            foreach ($c in @($data.clients)) {
                if ($c -and $c.client_id -and $c.secret) {
                    [void]$clients.Add(@{
                        client_id = [string]$c.client_id
                        secret = [string]$c.secret
                        paired = [string]$c.paired
                        ip = [string]$c.ip
                    })
                }
            }
        }
    }

    $pairings = @{ server_id = $serverId; clients = $clients }
    if (-not $serverId) {
        $pairings.server_id = "srv-" + (Get-RandomHex -ByteCount 6)
        Write-Pairings -Pairings $pairings
    }
    return $pairings
}

function Get-PairedSecret {
    param([hashtable]$Pairings, [string]$ClientId)

    $entry = Get-PairedClient -Pairings $Pairings -ClientId $ClientId
    if ($entry) {
        return ,(ConvertFrom-HexString -Hex $entry.secret)
    }
    return $null
}

function Get-PairedClient {
    # Client ids match case-sensitively, as they do in the key-derivation transcript
    param([hashtable]$Pairings, [string]$ClientId)

    foreach ($c in $Pairings.clients) {
        if ($c.client_id -ceq $ClientId) { return $c }
    }
    return $null
}

function Set-PairedClient {
    param([hashtable]$Pairings, [string]$ClientId, [byte[]]$Secret, [string]$RemoteEndpoint)

    $remaining = New-Object System.Collections.ArrayList
    foreach ($c in $Pairings.clients) {
        if ($c.client_id -cne $ClientId) { [void]$remaining.Add($c) }
    }
    [void]$remaining.Add(@{
        client_id = $ClientId
        secret = ConvertTo-HexString -Bytes $Secret
        paired = (Get-Date).ToString("o")
        ip = $RemoteEndpoint
    })
    $Pairings.clients = $remaining
    Write-Pairings -Pairings $Pairings
    Write-Host "Stored pairing for client '$ClientId' in $($script:PairingsFilePath)" -ForegroundColor Green
}

function Clear-AllPairings {
    $pairings = Read-Pairings
    $count = $pairings.clients.Count
    $pairings.clients = New-Object System.Collections.ArrayList
    Write-Pairings -Pairings $pairings
    if (Test-Path -LiteralPath $script:LegacySecretFilePath) {
        Remove-Item -LiteralPath $script:LegacySecretFilePath -Force
    }
    Write-Host "Cleared $count client pairing(s)" -ForegroundColor Yellow
    return $true
}

function Test-ClientId {
    param([string]$ClientId)
    # \z, not $: $ also matches before a trailing newline
    return ($ClientId -cmatch '^[A-Za-z0-9._-]{1,64}\z')
}

# --- JSON parsing ---
# PowerShell 7's ConvertFrom-Json turns ISO-8601 strings into DateTime (and so would
# change pasted text). On 6+ messages are parsed with System.Text.Json, keeping every
# string as it was sent. Windows PowerShell 5.1's ConvertFrom-Json only converts the
# "\/Date(...)\/" form, which no client sends, so it is used as is there.

function ConvertFrom-JsonElement {
    param($Element)
    switch ($Element.ValueKind.ToString()) {
        'Object' {
            $table = [ordered]@{}
            foreach ($property in $Element.EnumerateObject()) {
                $table[$property.Name] = ConvertFrom-JsonElement -Element $property.Value
            }
            return [pscustomobject]$table
        }
        'Array' {
            $items = New-Object System.Collections.Generic.List[object]
            foreach ($item in $Element.EnumerateArray()) { $items.Add((ConvertFrom-JsonElement -Element $item)) }
            return ,($items.ToArray())
        }
        'String' { return $Element.GetString() }
        'Number' {
            $long = [long]0
            if ($Element.TryGetInt64([ref]$long)) { return $long }
            return $Element.GetDouble()
        }
        'True' { return $true }
        'False' { return $false }
        default { return $null }
    }
}

function ConvertFrom-JsonObject {
    # Parses one JSON object; throws for invalid JSON or any other root value (array,
    # string, number), so a message is always a single object
    param([string]$Json)

    if ($PSVersionTable.PSVersion.Major -ge 6) {
        $document = [System.Text.Json.JsonDocument]::Parse($Json)
        try {
            if ($document.RootElement.ValueKind.ToString() -ne 'Object') { throw "JSON message is not an object" }
            return (ConvertFrom-JsonElement -Element $document.RootElement)
        }
        finally {
            $document.Dispose()
        }
    }
    $parsed = ConvertFrom-Json -InputObject $Json
    if ($parsed -isnot [System.Management.Automation.PSCustomObject]) { throw "JSON message is not an object" }
    return $parsed
}

try {
    Add-Type -AssemblyName System.Windows.Forms
} catch {
    # Silently continue - forms may not be available
}

try {
    Add-Type -AssemblyName PresentationFramework  
} catch {
    # Silently continue - WPF may not be available
}

# Add .NET crypto types for AES encryption
Add-Type -AssemblyName System.Security

# Diffie-Hellman parameters (RFC 3526 - 2048-bit MODP Group)
# Use exact decimal value that matches Python's hex conversion
$script:DH_P = [System.Numerics.BigInteger]::Parse("32317006071311007300338913926423828248817941241140239112842009751400741706634354222619689417363569347117901737909704191754605873209195028853758986185622153212175412514901774520270235796078236248884246189477587641105928646099411723245426622522193230540919037680524235519125679715870117001058055877651038861847280257976054903569732561526167081339361799541336476559160368317896729073178384589680639671900977202194168647225871031411336429319536193471636533209717077448227988588565369208645296636077250268955505928362751121174096972998068410554359584866583291642136218231078990999448652468262416972035911852507045361090559")
$script:DH_G = [System.Numerics.BigInteger]::new(2)

# Load BigInteger support
Add-Type -AssemblyName System.Numerics

function Generate-DHKeypair {
    [CmdletBinding()]
    param()
    
    # Generate random private key
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $privateKeyBytes = New-Object byte[] 32
    $rng.GetBytes($privateKeyBytes)
    $rng.Dispose()
    
    # Convert to BigInteger and ensure it's in valid range
    $privateKey = [System.Numerics.BigInteger]::new($privateKeyBytes + @(0))  # Add 0 byte to ensure positive
    $privateKey = $privateKey % ($script:DH_P - 1) + 1
    
    # Compute public key: g^private mod p
    $publicKey = [System.Numerics.BigInteger]::ModPow($script:DH_G, $privateKey, $script:DH_P)
    
    return @{
        PrivateKey = $privateKey
        PublicKey = $publicKey
    }
}

function Compute-DHSharedSecret {
    [CmdletBinding()]
    param(
        [System.Numerics.BigInteger]$TheirPublicKey,
        [System.Numerics.BigInteger]$MyPrivateKey
    )
    
    # Compute shared secret: their_public^my_private mod p
    $sharedSecret = [System.Numerics.BigInteger]::ModPow($TheirPublicKey, $MyPrivateKey, $script:DH_P)
    
    # To create a big-endian byte array of fixed length (256 bytes) that matches Python's
    # `to_bytes()`, we perform the following steps:
    # 1. Get the little-endian byte array from .NET's ToByteArray(). This is variable length.
    # 2. Create a target 256-byte buffer, initialized to all zeros.
    # 3. Copy the little-endian bytes into the start of the buffer. This pads with zeros at the end.
    # 4. Reverse the entire buffer. This moves the number to the correct (right-aligned) position
    #    and effectively converts from padded little-endian to padded big-endian.
    
    $correctByteLength = 256 # 2048 bits
    $secretBytes = New-Object byte[] $correctByteLength
    
    # Get little-endian bytes from BigInteger
    $secretBytesRaw = $sharedSecret.ToByteArray()
    
    # --- THIS IS THE FIX ---
    # Determine the number of bytes to copy - the smaller of the source length or our fixed buffer size.
    # This handles the edge case where .NET adds an extra byte for signing, preventing a crash.
    $bytesToCopy = [System.Math]::Min($secretBytesRaw.Length, $correctByteLength)
    
    # Copy these bytes to the beginning of our fixed-size buffer
    [System.Array]::Copy($secretBytesRaw, 0, $secretBytes, 0, $bytesToCopy)
    
    # Reverse the entire buffer to get the final big-endian representation
    [System.Array]::Reverse($secretBytes)
    
    # Now hash the raw bytes with SHA-256
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    $hashBytes = $sha256.ComputeHash($secretBytes)
    $sha256.Dispose()
    
    return $hashBytes
}

function Test-DHHandshakeMessage {
    param([string]$Data)

    # Check for DH handshake - require both type field and dh_handshake value
    return ($Data -match '^\s*\{\s*"type"\s*:\s*"dh_handshake"' -or $Data.Contains('"type": "dh_handshake"'))
}

function Send-JsonLine {
    param([System.Net.Sockets.NetworkStream]$Stream, [hashtable]$Object)
    $json = $Object | ConvertTo-Json -Compress
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json + "`n")
    $Stream.Write($bytes, 0, $bytes.Length)
    $Stream.Flush()
}

function Send-EncryptedJsonLine {
    param([System.Net.Sockets.NetworkStream]$Stream, [hashtable]$Object, [byte[]]$KeyBytes)
    $json = $Object | ConvertTo-Json -Compress
    $encrypted = Encrypt-DHData -Data $json -KeyBytes $KeyBytes
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($encrypted + "`n")
    $Stream.Write($bytes, 0, $bytes.Length)
    $Stream.Flush()
}

# --- Message framing ---
# Every message is one line: it ends at a newline, or where the client closes the
# connection (one-way sends close without a newline). Reads are capped in size and
# bounded by a deadline, so a peer cannot make the server buffer without limit. In
# encrypted mode connections are also polled (see Add-PolledConnection), so a slow or
# silent peer holds only its own connection. Bytes after a newline stay in the reader
# for the next message.
$script:MaxPreAuthBytes = 1MB          # handshake, pairing and auth lines
$script:MaxMessageBytes = 32MB         # one message after authentication
$script:PreAuthSeconds = 15            # whole handshake + authentication phase
$script:MessageSeconds = 120           # reading one message after authentication
$script:MaxFileBytes = 100MB           # get_file

function New-ConnectionReader {
    param([System.Net.Sockets.NetworkStream]$Stream)
    return @{ Stream = $Stream; Pending = (New-Object System.IO.MemoryStream) }
}

function Read-FramedMessage {
    # Returns @{ Text; End } where End is 'newline', 'close' or 'idle'. Throws when the
    # message is larger than MaxBytes or the deadline passes. -UntilClose ignores
    # newlines (legacy -NoEncrypt plain text). -IdleMs > 0 ends the message, instead of
    # failing, when that long passes without data after something was received.
    param(
        [hashtable]$Reader,
        [long]$MaxBytes,
        [datetime]$Deadline,
        [switch]$UntilClose,
        [int]$IdleMs = 0
    )

    $message = New-Object System.IO.MemoryStream
    $buffer = New-Object byte[] 65536
    $end = $null

    # Start with what is left over from the previous read
    $pending = $Reader.Pending.ToArray()
    $Reader.Pending = New-Object System.IO.MemoryStream
    $chunks = @()
    if ($pending.Length -gt 0) { $chunks = @(,$pending) }

    while (-not $end) {
        if ($chunks.Count -gt 0) {
            $chunk = $chunks[0]
            $chunks = @()
            $count = $chunk.Length
        }
        else {
            $remainingMs = ($Deadline - (Get-Date)).TotalMilliseconds
            if ($remainingMs -le 0) { throw "Timed out reading from the client" }
            $timeoutMs = [int][Math]::Ceiling($remainingMs)
            if ($IdleMs -gt 0 -and $message.Length -gt 0) { $timeoutMs = [Math]::Min($timeoutMs, $IdleMs) }
            $Reader.Stream.ReadTimeout = [Math]::Max(1, $timeoutMs)
            try {
                $count = $Reader.Stream.Read($buffer, 0, $buffer.Length)
            }
            catch [System.IO.IOException] {
                if ($IdleMs -gt 0 -and $message.Length -gt 0 -and (Get-Date) -lt $Deadline) { $end = 'idle'; break }
                throw "Timed out or lost the connection reading from the client: $($_.Exception.Message)"
            }
            if ($count -eq 0) { $end = 'close'; break }
            $chunk = $buffer
        }

        $newline = if ($UntilClose) { -1 } else { [Array]::IndexOf($chunk, [byte]10, 0, $count) }
        $take = if ($newline -ge 0) { $newline } else { $count }
        if ($message.Length + $take -gt $MaxBytes) {
            throw "Message from the client is larger than $([Math]::Round($MaxBytes / 1MB)) MB"
        }
        $message.Write($chunk, 0, $take)
        if ($newline -ge 0) {
            $Reader.Pending.Write($chunk, $newline + 1, $count - $newline - 1)
            $end = 'newline'
        }
    }

    $text = [System.Text.Encoding]::UTF8.GetString($message.GetBuffer(), 0, [int]$message.Length)
    $message.Dispose()
    if ($end -eq 'newline') { $text = $text.TrimEnd("`r") }
    return @{ Text = $text; End = $end }
}

# --- Handshake key derivation (protocol v2) ---
# Both sides must compute these byte-for-byte identically to client/netpaste.py.
#   transcript = UTF8("netpaste-v2\n" + client_id + "\n" + server_id + "\n"
#                     + client_public_str + "\n" + server_public_str + "\n") || dh_key
#   pairing code   = (first 4 bytes of SHA256(UTF8("netpaste-sas") || transcript), big-endian) mod 10^6
#   pairing secret = HMAC-SHA256(key = dh_key, UTF8("netpaste-pair") || transcript)
#   session key    = HMAC-SHA256(key = pairing secret, UTF8("netpaste-session") || transcript)
# dh_key is SHA256 of the 256-byte big-endian DH shared value; public keys are the
# exact decimal strings sent on the wire.

function Get-HmacSha256 {
    param([byte[]]$Key, [byte[]]$Message)
    $hmac = New-Object System.Security.Cryptography.HMACSHA256 -ArgumentList (,$Key)
    $result = $hmac.ComputeHash($Message)
    $hmac.Dispose()
    return ,$result
}

function Join-Labeled {
    param([string]$Label, [byte[]]$Data)
    return ,([byte[]]([System.Text.Encoding]::UTF8.GetBytes($Label) + $Data))
}

function Get-HandshakeTranscript {
    param([string]$ClientId, [string]$ServerId, [string]$ClientPublicStr, [string]$ServerPublicStr, [byte[]]$DHKey)
    $header = "netpaste-v2`n$ClientId`n$ServerId`n$ClientPublicStr`n$ServerPublicStr`n"
    return ,(Join-Labeled -Label $header -Data $DHKey)
}

function Get-PairingCode {
    param([byte[]]$Transcript)
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    $hash = $sha256.ComputeHash((Join-Labeled -Label "netpaste-sas" -Data $Transcript))
    $sha256.Dispose()
    $n = ([uint64]$hash[0] -shl 24) -bor ([uint64]$hash[1] -shl 16) -bor ([uint64]$hash[2] -shl 8) -bor [uint64]$hash[3]
    return ($n % 1000000).ToString("D6")
}

function Get-PairingSecret {
    param([byte[]]$DHKey, [byte[]]$Transcript)
    return ,(Get-HmacSha256 -Key $DHKey -Message (Join-Labeled -Label "netpaste-pair" -Data $Transcript))
}

function Get-SessionKey {
    param([byte[]]$Secret, [byte[]]$Transcript)
    return ,(Get-HmacSha256 -Key $Secret -Message (Join-Labeled -Label "netpaste-session" -Data $Transcript))
}

function Complete-DHSession {
    param([hashtable]$Session, [string]$ClientPublicStr)

    # Keep the exact string the client sent; it is part of the key derivation transcript
    $clientPublicKey = [System.Numerics.BigInteger]::Parse($ClientPublicStr)
    if ($clientPublicKey -le 1 -or $clientPublicKey -ge ($script:DH_P - 1)) {
        throw "Invalid client public key"
    }
    $Session.DHKey = Compute-DHSharedSecret -TheirPublicKey $clientPublicKey -MyPrivateKey $Session.OurKeys.PrivateKey
    $Session.Transcript = Get-HandshakeTranscript -ClientId $Session.ClientId -ServerId $Session.ServerId `
        -ClientPublicStr $ClientPublicStr -ServerPublicStr $Session.ServerPublicStr -DHKey $Session.DHKey
}

function Handle-DHHandshake {
    [CmdletBinding()]
    param(
        [System.Net.Sockets.NetworkStream]$Stream,
        [string]$HandshakeData
    )
    
    try {
        # Parse client handshake
        $clientMsg = ConvertFrom-JsonObject -Json $HandshakeData
        
        if ($clientMsg.type -ne "dh_handshake") {
            throw "Invalid handshake message type"
        }

        if ($clientMsg.v -ne 2 -or -not (Test-ClientId -ClientId $clientMsg.client_id)) {
            Send-JsonLine -Stream $Stream -Object @{
                type = "error"
                message = "Unsupported client protocol. Update netpaste.py, then pair with: nppair (netpaste.py --pair)"
            }
            throw "Client did not send a v2 handshake with a valid client_id"
        }

        $clientId = [string]$clientMsg.client_id
        $isPairing = ($clientMsg.pair -eq $true)
        if ($isPairing) {
            # Pairing: the client commits to its public key and reveals it only after seeing ours,
            # so a man-in-the-middle cannot search for keys that make the two pairing codes match
            if (-not ([string]$clientMsg.commit -cmatch '^[0-9a-f]{64}$')) {
                throw "Pairing handshake without a valid commitment"
            }
        }

        $pairings = Read-Pairings
        $secret = Get-PairedSecret -Pairings $pairings -ClientId $clientId
        
        # Generate our key pair
        $ourKeys = Generate-DHKeypair
        
        $session = @{
            ClientId = $clientId
            IsPairing = $isPairing
            Commit = [string]$clientMsg.commit
            ServerId = $pairings.server_id
            OurKeys = $ourKeys
            ServerPublicStr = $ourKeys.PublicKey.ToString()
            Secret = $secret
            Pairings = $pairings
            DHKey = $null
            Transcript = $null
        }
        
        # Send our public key - use string to avoid JSON precision loss
        Send-JsonLine -Stream $Stream -Object @{
            type = "dh_response"
            v = 2
            server_id = $pairings.server_id
            public_key_str = $session.ServerPublicStr
            paired = [bool]$secret
        }
        
        if (-not $isPairing) {
            Complete-DHSession -Session $session -ClientPublicStr ([string]$clientMsg.public_key_str)
        }
        
        Write-Host "DH handshake with client '$clientId' (paired: $([bool]$secret), pairing: $isPairing)" -ForegroundColor Gray
        return $session
    }
    catch {
        Write-Host "DH handshake failed: $($_.Exception.Message)" -ForegroundColor Red
        return $null
    }
}

function Show-PairingDialog {
    param([string]$ClientId, [string]$RemoteEndpoint, [string]$Code, $Existing)

    $spacedCode = $Code.Substring(0, 3) + " " + $Code.Substring(3)
    $replaces = ""
    if ($Existing) {
        $replaces = "A pairing for client '$ClientId' already exists (paired $($Existing.paired) from $($Existing.ip)). " +
            "Approving REPLACES it: the client holding the old pairing stops working until it pairs again.`n`n"
    }
    $message = "Pairing request from client '$ClientId' at $RemoteEndpoint.`n`n" +
        $replaces +
        "Approve only if the terminal on that client shows this same code:`n`n" +
        "        $spacedCode`n`n" +
        "If the codes differ, someone may be intercepting the connection. Approve pairing?"

    try {
        [System.Reflection.Assembly]::LoadWithPartialName("System.Windows.Forms") | Out-Null
        $result = [System.Windows.Forms.MessageBox]::Show(
            $message,
            "Net Paste - Pair New Client",
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Warning,
            [System.Windows.Forms.MessageBoxDefaultButton]::Button2,
            [System.Windows.Forms.MessageBoxOptions]::ServiceNotification
        )
        return ($result -eq [System.Windows.Forms.DialogResult]::Yes)
    }
    catch {
        Write-Host "Pairing dialog failed: $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}

function Handle-PairRequest {
    param([System.Net.Sockets.NetworkStream]$Stream, [hashtable]$Session, [string]$RemoteEndpoint)

    $code = Get-PairingCode -Transcript $Session.Transcript
    Write-Host "Pairing request from client '$($Session.ClientId)' at $RemoteEndpoint - code $code" -ForegroundColor Yellow

    $existing = Get-PairedClient -Pairings $Session.Pairings -ClientId $Session.ClientId
    if (-not (Show-PairingDialog -ClientId $Session.ClientId -RemoteEndpoint $RemoteEndpoint -Code $code -Existing $existing)) {
        Write-Host "Pairing rejected" -ForegroundColor Red
        Send-JsonLine -Stream $Stream -Object @{ type = "pair_response"; status = "rejected" }
        return
    }

    # The secret is derived from this connection's DH exchange; it never crosses the wire
    $secret = Get-PairingSecret -DHKey $Session.DHKey -Transcript $Session.Transcript
    Set-PairedClient -Pairings $Session.Pairings -ClientId $Session.ClientId -Secret $secret -RemoteEndpoint $RemoteEndpoint

    # Encrypting the approval with the new session key proves to the client we derived the same secret
    $sessionKey = Get-SessionKey -Secret $secret -Transcript $Session.Transcript
    Send-EncryptedJsonLine -Stream $Stream -KeyBytes $sessionKey -Object @{ type = "pair_response"; status = "approved" }
}

function Handle-Authentication {
    [CmdletBinding()]
    param(
        [System.Net.Sockets.NetworkStream]$Stream,
        [hashtable]$Session,
        [string]$RemoteEndpoint,
        [string]$Line
    )
    # Takes the client's line after the handshake. Returns the session key for an
    # authenticated connection, otherwise $null (pairing requests also return $null:
    # a pairing connection carries no command).
    
    try {
        $line = $Line.Trim()
        if (-not $line) {
            throw "No authentication message received"
        }

        if ($Session.IsPairing) {
            $msg = ConvertFrom-JsonObject -Json $line
            if ($msg.type -cne "pair_request") {
                throw "Expected pair_request, got '$($msg.type)'"
            }
            $revealed = [string]$msg.public_key_str
            $sha256 = [System.Security.Cryptography.SHA256]::Create()
            $revealedHash = ConvertTo-HexString -Bytes $sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($revealed))
            $sha256.Dispose()
            if ($revealedHash -cne $Session.Commit) {
                throw "Revealed public key does not match the commitment"
            }
            Complete-DHSession -Session $Session -ClientPublicStr $revealed
            Handle-PairRequest -Stream $Stream -Session $Session -RemoteEndpoint $RemoteEndpoint
            return $null
        }

        if (-not (Test-EncryptedMessage -Data $line)) {
            throw "Unencrypted message on an authentication connection"
        }

        if (-not $Session.Secret) {
            Send-JsonLine -Stream $Stream -Object @{ type = "auth_response"; status = "rejected"; message = "Client not paired. Run on the client: nppair (netpaste.py --pair)" }
            throw "Client '$($Session.ClientId)' is not paired"
        }

        # Only a client holding the paired secret can derive this key; a man-in-the-middle cannot
        $sessionKey = Get-SessionKey -Secret $Session.Secret -Transcript $Session.Transcript
        $decrypted = Decrypt-DHData -EncryptedData $line -KeyBytes $sessionKey
        $authMsg = $null
        if ($decrypted) {
            try { $authMsg = ConvertFrom-JsonObject -Json $decrypted } catch { $authMsg = $null }
        }
        if (-not $authMsg -or $authMsg.type -cne "auth") {
            Send-JsonLine -Stream $Stream -Object @{ type = "auth_response"; status = "rejected"; message = "Session key mismatch. Re-pair on the client: nppair (netpaste.py --pair)" }
            throw "Session key mismatch for client '$($Session.ClientId)'"
        }

        Write-Host "Authenticated client '$($Session.ClientId)'" -ForegroundColor Green
        Send-EncryptedJsonLine -Stream $Stream -KeyBytes $sessionKey -Object @{ type = "auth_response"; status = "accepted" }
        return ,$sessionKey
    }
    catch {
        Write-Host "Authentication failed: $($_.Exception.Message)" -ForegroundColor Red
        return $null
    }
}

function Encrypt-DHData {
    [CmdletBinding()]
    param(
        [string]$Data,
        [byte[]]$KeyBytes
    )
    
    if (-not $KeyBytes -or $KeyBytes.Length -ne 32) {
        throw "32-byte key is required for DH encryption"
    }
    
    try {
        # Generate random IV
        $iv = New-Object byte[] 16
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($iv)
        $rng.Dispose()
        
        # Create AES encryptor using raw key bytes
        $aes = [System.Security.Cryptography.Aes]::Create()
        $aes.Key = $KeyBytes
        $aes.IV = $iv
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        
        $encryptor = $aes.CreateEncryptor()
        
        # Encrypt
        $dataBytes = [System.Text.Encoding]::UTF8.GetBytes($Data)
        $encryptedBytes = $encryptor.TransformFinalBlock($dataBytes, 0, $dataBytes.Length)
        
        # Combine IV and ciphertext (Array copies: "+" on byte arrays builds a boxed object[],
        # far too slow and large for a file response of 100+ MB)
        $combined = New-Object byte[] (16 + $encryptedBytes.Length)
        [System.Buffer]::BlockCopy($iv, 0, $combined, 0, 16)
        [System.Buffer]::BlockCopy($encryptedBytes, 0, $combined, 16, $encryptedBytes.Length)
        $base64 = [System.Convert]::ToBase64String($combined)
        
        # Clean up
        $encryptor.Dispose()
        $aes.Dispose()
        
        return "NETPASTE_ENCRYPTED:$base64"
    }
    catch {
        Write-Host "DH Encrypt error: $($_.Exception.Message)" -ForegroundColor Red
        return $null
    }
}

function Test-EncryptedMessage {
    param([string]$Data)
    
    return $Data.StartsWith("NETPASTE_ENCRYPTED:")
}

function Decrypt-DHData {
    [CmdletBinding()]
    param(
        [string]$EncryptedData,
        [byte[]]$KeyBytes
    )
    
    if (-not $KeyBytes -or $KeyBytes.Length -ne 32) {
        throw "32-byte key is required for DH decryption"
    }
    
    try {
        # Remove prefix
        if (-not $EncryptedData.StartsWith("NETPASTE_ENCRYPTED:")) {
            throw "Invalid encrypted data format"
        }
        
        $payload = $EncryptedData.Substring(19)  # Remove "NETPASTE_ENCRYPTED:" prefix
        $encryptedBytes = [System.Convert]::FromBase64String($payload)
        
        # Extract IV and ciphertext (by offset, not range slicing, which boxes every byte)
        if ($encryptedBytes.Length -lt 32 -or ($encryptedBytes.Length % 16) -ne 0) {
            throw "Encrypted data has an invalid length"
        }
        $iv = New-Object byte[] 16
        [System.Buffer]::BlockCopy($encryptedBytes, 0, $iv, 0, 16)
        
        # Create AES decryptor using raw key bytes
        $aes = [System.Security.Cryptography.Aes]::Create()
        $aes.Key = $KeyBytes
        $aes.IV = $iv
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        
        $decryptor = $aes.CreateDecryptor()
        
        # Decrypt
        $decryptedBytes = $decryptor.TransformFinalBlock($encryptedBytes, 16, $encryptedBytes.Length - 16)
        $plaintext = [System.Text.Encoding]::UTF8.GetString($decryptedBytes)
        
        # Clean up
        $decryptor.Dispose()
        $aes.Dispose()
        
        return $plaintext
    }
    catch {
        # The caller decides whether to surface this: before authentication anyone can cause it
        Write-Host "DH Decrypt error: $($_.Exception.Message)" -ForegroundColor Red
        return $null
    }
}

# Tray state. Event handlers below are plain script blocks that call these functions:
# a handler made with GetNewClosure() writes $script: variables into its own module
# scope, so flags it set never reached the main loop (the old Restart item did nothing).
$script:balloonAction = $null      # what a balloon click does: @{ Kind = 'console' | 'notification'; ... }
$script:lastConnectionBalloon = [datetime]::MinValue

function Request-TrayRestart {
    Write-Host "Restart requested from the tray menu" -ForegroundColor Yellow
    $script:shouldRestart = $true
    $script:shouldStop = $true
}

function Request-TrayExit {
    # The main loop ends and its finally block removes the icon and exits
    Write-Host "Exit requested from the tray menu" -ForegroundColor Yellow
    $script:shouldStop = $true
}

function Switch-ConsoleWindow {
    if ($script:consoleVisible) { Hide-ConsoleWindow } else { Show-ConsoleWindow }
}

function Invoke-TrayClearPairings {
    if (Clear-AllPairings) {
        [System.Windows.Forms.MessageBox]::Show(
            "All client pairings have been cleared. Each client must pair again with: netpaste --pair",
            "NetPaste",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Information
        ) | Out-Null
    }
}

function Invoke-BalloonClick {
    # One handler for every balloon: it does what the most recent balloon was for
    $action = $script:balloonAction
    if (-not $action) { return }
    if ($action.Kind -eq 'notification') {
        Show-NotificationDialog -Message $action.Message -RemoteEndpoint $action.RemoteEndpoint
    }
    else {
        Show-ConsoleWindow
    }
}

function Show-TrayBalloon {
    # Shows a balloon (if the tray is in use) and sets what clicking it does
    param([string]$Title, [string]$Text, [string]$Icon = 'Info', [hashtable]$Action = @{ Kind = 'console' })
    if (-not $script:notifyIcon) { return }
    $script:balloonAction = $Action
    $script:notifyIcon.ShowBalloonTip(5000, $Title, $Text, [System.Windows.Forms.ToolTipIcon]::$Icon)
}

function Initialize-SystemTray {
    [CmdletBinding()]
    param()
    
    # Create NotifyIcon
    $script:notifyIcon = New-Object System.Windows.Forms.NotifyIcon
    $script:notifyIcon.Visible = $true
    
    # Create icon from system resources (green circle for active)
    $script:notifyIcon.Icon = [System.Drawing.SystemIcons]::Information
    $script:notifyIcon.Text = "NetPaste v4.0 - Port $Port (Double-click to show/hide)"
    
    # Create context menu
    $contextMenu = New-Object System.Windows.Forms.ContextMenuStrip
    
    # Add menu items
    $showItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $showItem.Text = "Show Console"
    $showItem.add_Click({ param($sender, $e) Show-ConsoleWindow })
    
    $hideItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $hideItem.Text = "Hide Console"
    $hideItem.add_Click({ param($sender, $e) Hide-ConsoleWindow })
    
    $statusItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $statusItem.Text = "Status: Running on port $Port"
    $statusItem.Enabled = $false
    
    $restartItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $restartItem.Text = "Restart NetPaste"
    $restartItem.add_Click({ param($sender, $e) Request-TrayRestart })
    
    $separatorItem1 = New-Object System.Windows.Forms.ToolStripSeparator
    $separatorItem2 = New-Object System.Windows.Forms.ToolStripSeparator

    $clearSecretItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $clearSecretItem.Text = "Clear Client Pairings"
    $clearSecretItem.add_Click({ param($sender, $e) Invoke-TrayClearPairings })
    
    $exitItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $exitItem.Text = "Exit NetPaste"
    $exitItem.add_Click({ param($sender, $e) Request-TrayExit })
    
    # Add items to context menu
    $contextMenu.Items.Add($statusItem) | Out-Null
    $contextMenu.Items.Add($separatorItem1) | Out-Null
    $contextMenu.Items.Add($showItem) | Out-Null
    $contextMenu.Items.Add($hideItem) | Out-Null
    $contextMenu.Items.Add($separatorItem2) | Out-Null
    $contextMenu.Items.Add($clearSecretItem) | Out-Null
    $contextMenu.Items.Add($restartItem) | Out-Null
    $contextMenu.Items.Add($exitItem) | Out-Null
    
    $script:notifyIcon.ContextMenuStrip = $contextMenu
    
    # Add double-click to show/hide console
    $script:notifyIcon.add_DoubleClick({ param($sender, $e) Switch-ConsoleWindow })

    # The only balloon click handler
    $script:notifyIcon.add_BalloonTipClicked({ param($sender, $e) Invoke-BalloonClick })
}

# Add Win32 console API once
try {
    Add-Type -TypeDefinition @"
        using System;
        using System.Runtime.InteropServices;
        using System.Diagnostics;
        
        public static class Win32Console {
            [DllImport("kernel32.dll")]
            public static extern IntPtr GetConsoleWindow();
            
            [DllImport("user32.dll")]
            public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
            
            [DllImport("user32.dll")]
            public static extern IntPtr GetSystemMenu(IntPtr hWnd, bool bRevert);
            
            [DllImport("user32.dll")]
            public static extern bool DeleteMenu(IntPtr hMenu, uint uPosition, uint uFlags);
            
            [DllImport("user32.dll")]
            public static extern bool EnableMenuItem(IntPtr hMenu, uint uIDEnableItem, uint uEnable);
            
            [DllImport("kernel32.dll")]
            public static extern bool SetConsoleCtrlHandler(ConsoleCtrlDelegate HandlerRoutine, bool Add);
            
            public delegate bool ConsoleCtrlDelegate(uint CtrlType);
            
            public const int SW_HIDE = 0;
            public const int SW_SHOW = 5;
            public const int SW_RESTORE = 9;
            public const uint SC_CLOSE = 0xF060;
            public const uint MF_BYCOMMAND = 0x00000000;
            public const uint MF_GRAYED = 0x00000001;
            public const uint MF_ENABLED = 0x00000000;
            
            // Control signals
            public const uint CTRL_C_EVENT = 0;
            public const uint CTRL_BREAK_EVENT = 1;
            public const uint CTRL_CLOSE_EVENT = 2;
            public const uint CTRL_LOGOFF_EVENT = 5;
            public const uint CTRL_SHUTDOWN_EVENT = 6;
        }
"@ -ErrorAction SilentlyContinue
} catch {
    # Type already exists, ignore
}

# Add Win32 focus/window management API once
try {
    Add-Type -TypeDefinition @"
        using System;
        using System.Runtime.InteropServices;

        public class Win32Focus {
            [DllImport("user32.dll")]
            public static extern bool SetForegroundWindow(IntPtr hWnd);
            [DllImport("user32.dll")]
            public static extern bool BringWindowToTop(IntPtr hWnd);
            [DllImport("user32.dll")]
            public static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);
            [DllImport("user32.dll")]
            public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
            [DllImport("user32.dll")]
            public static extern bool AllowSetForegroundWindow(int dwProcessId);
            [DllImport("user32.dll")]
            public static extern IntPtr GetForegroundWindow();
            [DllImport("user32.dll")]
            public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);
            [DllImport("kernel32.dll")]
            public static extern uint GetCurrentThreadId();
            public static readonly IntPtr HWND_TOPMOST = new IntPtr(-1);
            public static readonly IntPtr HWND_NOTOPMOST = new IntPtr(-2);
            public const uint SWP_NOMOVE = 0x0002;
            public const uint SWP_NOSIZE = 0x0001;
        }
"@ -ErrorAction SilentlyContinue
} catch {
    # Type already exists, ignore
}

function Set-WindowForeground {
    param([IntPtr]$Handle)
    try {
        # Attach to the foreground window's thread to bypass Windows focus restrictions
        $foregroundHwnd = [Win32Focus]::GetForegroundWindow()
        $dummy = [uint32]0
        $foregroundThread = [Win32Focus]::GetWindowThreadProcessId($foregroundHwnd, [ref]$dummy)
        $ourThread = [Win32Focus]::GetCurrentThreadId()
        $attached = $false
        if ($foregroundThread -ne $ourThread) {
            $attached = [Win32Focus]::AttachThreadInput($ourThread, $foregroundThread, $true)
        }

        [Win32Console]::ShowWindow($Handle, 9) | Out-Null  # SW_RESTORE
        [Win32Focus]::BringWindowToTop($Handle) | Out-Null
        [Win32Focus]::SetForegroundWindow($Handle) | Out-Null
        # Temporarily set as topmost then remove to force to front
        [Win32Focus]::SetWindowPos($Handle, [Win32Focus]::HWND_TOPMOST, 0, 0, 0, 0,
            [Win32Focus]::SWP_NOMOVE -bor [Win32Focus]::SWP_NOSIZE) | Out-Null
        [Win32Focus]::SetWindowPos($Handle, [Win32Focus]::HWND_NOTOPMOST, 0, 0, 0, 0,
            [Win32Focus]::SWP_NOMOVE -bor [Win32Focus]::SWP_NOSIZE) | Out-Null

        if ($attached) {
            [Win32Focus]::AttachThreadInput($ourThread, $foregroundThread, $false) | Out-Null
        }
    } catch {
        # Best-effort focus
    }
}

function Show-ConsoleWindow {
    try {
        $consoleWindow = [Win32Console]::GetConsoleWindow()
        Set-WindowForeground -Handle $consoleWindow
        $script:consoleVisible = $true
    }
    catch {
        # Could not show console window
    }
}

function Hide-ConsoleWindow {
    try {
        $consoleWindow = [Win32Console]::GetConsoleWindow()
        [Win32Console]::ShowWindow($consoleWindow, 0) # SW_HIDE
        $script:consoleVisible = $false
    }
    catch {
        # Could not hide console window
    }
}

function ConvertFrom-RtfFieldText {
    # The text of an RTF fragment with groups, control words and escapes removed, as
    # Word reads a field instruction ({\*\fldinst {HYPER}{LINK} ...} reads "HYPERLINK ...")
    param([string]$Rtf)

    $out = New-Object System.Text.StringBuilder
    $i = 0
    while ($i -lt $Rtf.Length) {
        $c = $Rtf[$i]
        if ($c -eq '{' -or $c -eq '}' -or $c -eq "`r" -or $c -eq "`n") { $i++; continue }
        if ($c -ne '\') { [void]$out.Append($c); $i++; continue }
        $next = if ($i + 1 -lt $Rtf.Length) { $Rtf[$i + 1] } else { '' }
        if ($next -eq '\' -or $next -eq '{' -or $next -eq '}') { [void]$out.Append($next); $i += 2; continue }
        if ($next -eq "'") {
            $hex = $Rtf.Substring($i + 2, [Math]::Min(2, $Rtf.Length - $i - 2))
            $value = 0
            if ([int]::TryParse($hex, [System.Globalization.NumberStyles]::HexNumber, $null, [ref]$value)) { [void]$out.Append([char]$value) }
            $i += 2 + $hex.Length
            continue
        }
        $m = [regex]::Match($Rtf.Substring($i), '^\\([a-zA-Z]{1,32})(-?\d{1,10})? ?')
        if ($m.Success) {
            $word = $m.Groups[1].Value
            if ($word -ceq 'u' -and $m.Groups[2].Success) {
                $code = [int]$m.Groups[2].Value
                if ($code -lt 0) { $code += 65536 }
                [void]$out.Append([char]$code)
            }
            elseif ($word -in @('par', 'line', 'tab', 'sect')) { [void]$out.Append(' ') }
            $i += $m.Length
            continue
        }
        # Other control symbols (\*, \~, \-, ...)
        if ($next -eq '~') { [void]$out.Append(' ') }
        $i += 2
    }
    return $out.ToString()
}

function Test-RtfSafe {
    # Returns $null when the RTF has no active content, otherwise why it was refused.
    # Refuses embedded or linked objects and templates, and any field other than a
    # HYPERLINK to an http(s) or mailto address (DDEAUTO, INCLUDETEXT, INCLUDEPICTURE ...
    # are how RTF documents run commands or fetch remote files).
    param([string]$Rtf)

    # A control word is a backslash not itself escaped: an even number of backslashes before it
    # (C:\\template in RTF is the text C:\template, not the \template control word)
    $active = [regex]::Match($Rtf, '(?<!\\)(?:\\\\)*\\(object|objdata|objclass|objemb|objlink|objautlink|objupdate|objocx|datastore|template)(?![a-zA-Z])',
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($active.Success) { return "it contains \$($active.Groups[1].Value.ToLowerInvariant()) (embedded or linked content)" }

    foreach ($field in [regex]::Matches($Rtf, '(?<!\\)(?:\\\\)*(?<word>\\fldinst)(?![a-zA-Z])', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
        # The instruction runs to the end of the group that holds \fldinst
        $depth = 0
        $start = $field.Groups['word'].Index
        $j = $start
        while ($j -lt $Rtf.Length) {
            $ch = $Rtf[$j]
            if ($ch -eq '\') { $j += 2; continue }
            if ($ch -eq '{') { $depth++ }
            elseif ($ch -eq '}') { if ($depth -eq 0) { break }; $depth-- }
            $j++
        }
        $instruction = (ConvertFrom-RtfFieldText -Rtf $Rtf.Substring($start, $j - $start)).Trim()
        $instruction = [regex]::Replace($instruction, '\s+', ' ')
        if ($instruction -notmatch '^HYPERLINK "(?:https?://|mailto:)[^"\s]*"(?: \\[lmnot](?: "[^"]*")?)*$') {
            $shown = if ($instruction.Length -gt 60) { $instruction.Substring(0, 60) + '...' } else { $instruction }
            return "it contains a field other than an http(s)/mailto link: $shown"
        }
    }
    return $null
}

function ConvertFrom-RichText {
    # The HTML, RTF and plain text of what is in a RichTextBox, after the user edited
    # the formatted copy in the paste dialog. Walks a hidden copy character by
    # character (SelectionFont reports one style for a mixed selection, so ranges
    # can't be trusted) and maps what the dialog's toolbar can produce back to HTML:
    # bold, italic, strike, underline, monospace (code; whole monospace paragraphs
    # become a code block), bullets ("•<tab>" or RichEdit bullets), numbered items
    # ("1.<tab>"), indented paragraphs (quotes), larger bold text (headings) and
    # line breaks within a paragraph. Link targets are not kept; URLs in the text
    # become links again.
    param([string]$Rtf)

    $box = New-Object System.Windows.Forms.RichTextBox
    $null = $box.Handle
    $box.Rtf = $Rtf
    $text = $box.Text
    $isMono = { param($font) $font -and $font.Name -match 'Consolas|Courier|Cascadia|Menlo|Mono' }
    $encode = {
        param([string]$s)
        $s = [System.Net.WebUtility]::HtmlEncode($s)
        $s = [regex]::Replace($s, '(?<![="])\bhttps?://[^\s<>&]+[^\s<>&.,;:!?)]', { param($m) "<a href=`"$($m.Value)`">$($m.Value)</a>" })
        return ($s -replace "`v", '<br>')
    }

    # Paragraphs: [kind, html] where kind is p, h1-h3, pre, quote, ul or ol
    $paragraphs = New-Object System.Collections.Generic.List[object]
    $offset = 0
    foreach ($line in ($text -split "`n")) {
        $start = $offset
        $offset += $line.Length + 1
        $box.Select($start, 0)
        $bullet = $box.SelectionBullet
        $indent = $box.SelectionIndent + $box.SelectionHangingIndent
        $body = $line
        $bodyStart = $start
        $kind = 'p'
        if ($bullet) { $kind = 'ul' }
        elseif ($line -match '^\s*[•◦▪-]\t') { $kind = 'ul'; $bodyStart += $Matches[0].Length; $body = $line.Substring($Matches[0].Length) }
        elseif ($line -match '^\s*\d+[.)]\t') { $kind = 'ol'; $bodyStart += $Matches[0].Length; $body = $line.Substring($Matches[0].Length) }
        elseif ($indent -gt 0) { $kind = 'quote' }

        # Runs of characters with the same look
        $runs = New-Object System.Collections.Generic.List[object]
        $allMono = $body.Length -gt 0
        $allBig = $body.Length -gt 0
        $maxSize = 0
        for ($i = 0; $i -lt $body.Length; $i++) {
            $box.Select($bodyStart + $i, 1)
            $font = $box.SelectionFont
            $mono = [bool](& $isMono $font)
            $size = if ($font) { $font.SizeInPoints } else { 11 }
            if (-not $mono) { $allMono = $false }
            if ($size -lt 13 -or -not ($font -and $font.Bold)) { $allBig = $false }
            if ($size -gt $maxSize) { $maxSize = $size }
            $key = if ($font) { "$($font.Bold)|$($font.Italic)|$($font.Strikeout)|$($font.Underline)|$mono" } else { 'none' }
            if ($runs.Count -and $runs[$runs.Count - 1].Key -eq $key) {
                $runs[$runs.Count - 1].Text += $body[$i]
            }
            else {
                $runs.Add([pscustomobject]@{ Key = $key; Text = [string]$body[$i]; Font = $font; Mono = $mono })
            }
        }
        if ($kind -eq 'p' -and $allMono -and $body.Trim()) { $kind = 'pre' }
        if ($kind -eq 'p' -and $allBig) { $kind = if ($maxSize -ge 17) { 'h1' } elseif ($maxSize -ge 15) { 'h2' } else { 'h3' } }

        $html = ''
        foreach ($run in $runs) {
            if ($kind -eq 'pre') { $html += [System.Net.WebUtility]::HtmlEncode(($run.Text -replace "`v", "`n")); continue }
            $part = & $encode $run.Text
            $font = $run.Font
            if ($font) {
                if ($run.Mono) { $part = "<code style=`"font-family:Consolas,Menlo,monospace`">$part</code>" }
                if ($font.Strikeout) { $part = "<s>$part</s>" }
                if ($font.Underline -and $part -notmatch '^<a ') { $part = "<u>$part</u>" }
                if ($font.Italic) { $part = "<i>$part</i>" }
                if ($font.Bold -and $kind -notmatch '^h\d$') { $part = "<b>$part</b>" }
            }
            $html += $part
        }
        $paragraphs.Add(@($kind, $html, $body.Trim().Length -eq 0))
    }

    # Group paragraphs: consecutive list items, quote lines and code lines share one block
    $out = New-Object System.Text.StringBuilder
    $i = 0
    while ($i -lt $paragraphs.Count) {
        $kind, $html, $empty = $paragraphs[$i]
        if ($kind -in @('ul', 'ol', 'quote', 'pre')) {
            $items = @()
            while ($i -lt $paragraphs.Count -and $paragraphs[$i][0] -eq $kind) { $items += $paragraphs[$i][1]; $i++ }
            switch ($kind) {
                'ul' { [void]$out.Append('<ul>' + (($items | ForEach-Object { "<li>$_</li>" }) -join '') + '</ul>') }
                'ol' { [void]$out.Append('<ol>' + (($items | ForEach-Object { "<li>$_</li>" }) -join '') + '</ol>') }
                'quote' { [void]$out.Append('<blockquote style="border-left:3px solid #ccc;margin:0 0 0 4px;padding-left:10px;color:#555">' + ($items -join '<br>') + '</blockquote>') }
                'pre' { [void]$out.Append('<pre style="font-family:Consolas,Menlo,monospace"><code>' + ($items -join "`n") + '</code></pre>') }
            }
            [void]$out.Append("`n")
            continue
        }
        if (-not $empty) {
            [void]$out.Append("<$kind>$html</$kind>`n")
        }
        $i++
    }
    $plain = ($text -replace "`v", "`n")
    $result = [pscustomobject]@{ Html = $out.ToString().TrimEnd(); Rtf = $box.Rtf; Text = $plain }
    $box.Dispose()
    return $result
}

function Show-PasteDialog {
    # Plain text gets one editable box. Formatted text (client --format) also has
    # HTML and RTF copies: tabs show the formatted text (open by default, and
    # editable, with a small toolbar), the plain text and the raw HTML, so the user
    # sees each copy before approving, and checkboxes pick which copies go on the
    # clipboard. Editing the formatted text rebuilds all three copies from the edit
    # (ConvertFrom-RichText), so Slack, Gmail, Docs and Word paste what was edited.
    # Sets $script:editedText and, for formatted text, $script:editedHtml,
    # $script:editedRtf and $script:pasteFormats (the ticked ones of 'text', 'html', 'rtf')
    # -Warning is shown in red above the text (e.g. why the formatted copies were dropped)
    param([string]$Data, [string]$RemoteEndpoint, [string]$Html, [string]$Rtf, [string]$Warning)

    $rich = [bool]$Rtf
    $script:pasteFormats = @('text')
    $script:editedHtml = $Html
    $script:editedRtf = $Rtf

    try {
        Add-Type -AssemblyName System.Windows.Forms
        Add-Type -AssemblyName System.Drawing

        $anchorAll = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Bottom -bor
                     [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right
        $anchorBottomRight = [System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Right
        $anchorBottomLeft = [System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Left
        $anchorTopLeft = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left

        $form = New-Object System.Windows.Forms.Form
        $form.Text = "NetPaste - Incoming Data from $RemoteEndpoint"
        $form.Size = New-Object System.Drawing.Size(700, 520)
        $form.StartPosition = "CenterScreen"
        $form.TopMost = $true
        $form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::Sizable
        $form.MaximizeBox = $true

        $label = New-Object System.Windows.Forms.Label
        $label.Location = New-Object System.Drawing.Point(10, 10)
        $label.Size = New-Object System.Drawing.Size(660, 40)
        if ($rich) {
            $label.Text = "Received formatted text ($($Data.Length) characters) from $RemoteEndpoint.`nEdit it in the Formatted tab if needed; the other tabs show what each copy will hold. Untick copies you don't want:"
        }
        else {
            $label.Text = "Received $($Data.Length) characters from $RemoteEndpoint`nEdit the text below if needed, then click 'Copy to Clipboard' or 'Cancel':"
        }
        $textTop = 55
        if ($Warning) {
            $warningLabel = New-Object System.Windows.Forms.Label
            $warningLabel.Location = New-Object System.Drawing.Point(10, 50)
            $warningLabel.Size = New-Object System.Drawing.Size(660, 32)
            $warningLabel.ForeColor = [System.Drawing.Color]::DarkRed
            $warningLabel.Text = $Warning
            $form.Controls.Add($warningLabel)
            $textTop = 85
        }

        $codeFont = New-Object System.Drawing.Font("Cascadia Code", 11)
        # Fallback to Consolas if Cascadia Code is not available
        if (-not $codeFont.Name.Contains("Cascadia")) {
            $codeFont = New-Object System.Drawing.Font("Consolas", 11)
        }
        $newBox = {
            param([bool]$ReadOnly)
            $box = New-Object System.Windows.Forms.RichTextBox
            $box.Multiline = $true
            $box.AcceptsTab = $true
            $box.WordWrap = $false
            $box.ScrollBars = "Both"
            $box.Font = $codeFont
            $box.ReadOnly = $ReadOnly
            $box.DetectUrls = $false
            if ($ReadOnly) { $box.BackColor = [System.Drawing.SystemColors]::Window }
            return $box
        }

        $checks = @{}
        if ($rich) {
            # Shared state for the event handlers (closures copy variables, not this table)
            $state = @{ Edited = $false }

            $editor = & $newBox $false
            $editor.WordWrap = $true
            $editor.Font = New-Object System.Drawing.Font("Calibri", 11)
            try { $editor.Rtf = $Rtf }
            catch { $editor.Text = $Data; Write-Host "Could not show the RTF copy: $($_.Exception.Message)" -ForegroundColor Yellow }
            $editor.Modified = $false

            $plainBox = & $newBox $true
            $plainBox.Text = $Data
            $htmlBox = & $newBox $true
            $htmlBox.WordWrap = $true
            $htmlBox.Text = $Html

            # Formatting toolbar for the editor
            $toolbar = New-Object System.Windows.Forms.FlowLayoutPanel
            $toolbar.Location = New-Object System.Drawing.Point(10, 52)
            $toolbar.Size = New-Object System.Drawing.Size(660, 30)
            $toolbar.Anchor = $anchorTopLeft
            $toggleStyle = {
                param([System.Drawing.FontStyle]$Style)
                $font = if ($editor.SelectionFont) { $editor.SelectionFont } else { $editor.Font }
                $editor.SelectionFont = New-Object System.Drawing.Font($font, ($font.Style -bxor $Style))
                $state.Edited = $true
                $editor.Focus()
            }.GetNewClosure()
            $toggleCode = {
                $font = if ($editor.SelectionFont) { $editor.SelectionFont } else { $editor.Font }
                $name = if ($font.Name -match 'Consolas|Courier|Cascadia|Menlo|Mono') { 'Calibri' } else { 'Consolas' }
                $editor.SelectionFont = New-Object System.Drawing.Font($name, $font.Size, $font.Style)
                $state.Edited = $true
                $editor.Focus()
            }.GetNewClosure()
            $toggleBullet = { $editor.SelectionBullet = -not $editor.SelectionBullet; $state.Edited = $true; $editor.Focus() }.GetNewClosure()
            $toggleQuote = {
                $editor.SelectionIndent = if ($editor.SelectionIndent -gt 0) { 0 } else { 24 }
                $state.Edited = $true
                $editor.Focus()
            }.GetNewClosure()
            foreach ($tool in @(
                    @('B', 'Bold (Ctrl+B)', { & $toggleStyle ([System.Drawing.FontStyle]::Bold) }.GetNewClosure(), [System.Drawing.FontStyle]::Bold),
                    @('I', 'Italic (Ctrl+I)', { & $toggleStyle ([System.Drawing.FontStyle]::Italic) }.GetNewClosure(), [System.Drawing.FontStyle]::Italic),
                    @('S', 'Strikethrough', { & $toggleStyle ([System.Drawing.FontStyle]::Strikeout) }.GetNewClosure(), [System.Drawing.FontStyle]::Strikeout),
                    @('Code', 'Code (monospace)', $toggleCode, [System.Drawing.FontStyle]::Regular),
                    @('List', 'Bulleted list', $toggleBullet, [System.Drawing.FontStyle]::Regular),
                    @('Quote', 'Quote (indent)', $toggleQuote, [System.Drawing.FontStyle]::Regular))) {
                $button = New-Object System.Windows.Forms.Button
                $button.Text = $tool[0]
                $button.AutoSize = $true
                $button.Height = 26
                $button.Font = New-Object System.Drawing.Font("Segoe UI", 9, $tool[3])
                $button.TabStop = $false
                $tip = New-Object System.Windows.Forms.ToolTip
                $tip.SetToolTip($button, $tool[1])
                $button.add_Click($tool[2])
                $toolbar.Controls.Add($button)
            }
            $editor.add_KeyDown({
                param($sender, $e)
                if ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::B) { & $toggleStyle ([System.Drawing.FontStyle]::Bold); $e.SuppressKeyPress = $true }
                elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::I) { & $toggleStyle ([System.Drawing.FontStyle]::Italic); $e.SuppressKeyPress = $true }
            }.GetNewClosure())
            $editor.add_TextChanged({ $state.Edited = $true }.GetNewClosure())

            $tabs = New-Object System.Windows.Forms.TabControl
            $tabs.Location = New-Object System.Drawing.Point(10, 85)
            $tabs.Size = New-Object System.Drawing.Size(660, 352)
            $tabs.Anchor = $anchorAll
            foreach ($tab in @(@('Formatted', $editor), @('Plain text', $plainBox), @('HTML source', $htmlBox))) {
                $page = New-Object System.Windows.Forms.TabPage
                $page.Text = $tab[0]
                $tab[1].Dock = [System.Windows.Forms.DockStyle]::Fill
                $page.Controls.Add($tab[1])
                $tabs.TabPages.Add($page) | Out-Null
            }
            # The formatted text is what opens first
            $tabs.SelectedIndex = 0

            # After an edit, the other tabs show the copies rebuilt from it
            $refresh = {
                if ($state.Edited -or $editor.Modified) {
                    $converted = ConvertFrom-RichText -Rtf $editor.Rtf
                    $state.Converted = $converted
                    $plainBox.Text = $converted.Text
                    $htmlBox.Text = $converted.Html
                }
            }.GetNewClosure()
            $tabs.add_SelectedIndexChanged({ if ($tabs.SelectedIndex -ne 0) { & $refresh } }.GetNewClosure())

            $form.Controls.Add($toolbar)
            $form.Controls.Add($tabs)

            $x = 10
            foreach ($format in @(@('text', 'Plain text'), @('html', 'HTML'), @('rtf', 'RTF'))) {
                $check = New-Object System.Windows.Forms.CheckBox
                $check.Location = New-Object System.Drawing.Point($x, 448)
                $check.Size = New-Object System.Drawing.Size(95, 24)
                $check.Text = $format[1]
                $check.Checked = [bool]($format[0] -ne 'html' -or $Html)
                $check.Enabled = [bool]($format[0] -ne 'html' -or $Html)
                $check.Anchor = $anchorBottomLeft
                $form.Controls.Add($check)
                $checks[$format[0]] = $check
                $x += 100
            }
        }
        else {
            $textBox = & $newBox $false
            $textBox.Text = $Data
            $textBox.SelectionStart = 0
            $textBox.SelectionLength = 0
            $textBox.Location = New-Object System.Drawing.Point(10, $textTop)
            $textBox.Size = New-Object System.Drawing.Size(660, (435 - $textTop))
            $textBox.Anchor = $anchorAll
            $form.Controls.Add($textBox)
        }

        $copyButton = New-Object System.Windows.Forms.Button
        $copyButton.Location = New-Object System.Drawing.Point(480, 445)
        $copyButton.Size = New-Object System.Drawing.Size(120, 30)
        $copyButton.Text = "Copy to Clipboard"
        $copyButton.Anchor = $anchorBottomRight
        $copyButton.DialogResult = [System.Windows.Forms.DialogResult]::OK

        $cancelButton = New-Object System.Windows.Forms.Button
        $cancelButton.Location = New-Object System.Drawing.Point(605, 445)
        $cancelButton.Size = New-Object System.Drawing.Size(65, 30)
        $cancelButton.Text = "Cancel"
        $cancelButton.Anchor = $anchorBottomRight
        $cancelButton.DialogResult = [System.Windows.Forms.DialogResult]::Cancel

        # Copy stays disabled for the first second (a key press already on its way cannot
        # approve), and while nothing is ticked there is nothing to copy
        if ($rich) {
            $anyChecked = { [bool]($checks.Values | Where-Object { $_.Checked }) }.GetNewClosure()
            $copyGate = Add-ApprovalDelay -Form $form -Button $copyButton -CanEnable $anyChecked
            $updateCopy = { $copyButton.Enabled = $copyGate.Open -and (& $anyChecked) }.GetNewClosure()
            foreach ($check in $checks.Values) { $check.add_CheckedChanged($updateCopy) }
        }
        else {
            Add-ApprovalDelay -Form $form -Button $copyButton | Out-Null
        }

        $form.Controls.Add($label)
        $form.Controls.Add($copyButton)
        $form.Controls.Add($cancelButton)
        # Enter makes a new line in the editors; Ctrl+Enter or the button copies
        if (-not $rich) { $form.AcceptButton = $copyButton }
        $form.CancelButton = $cancelButton
        if ($rich) {
            $form.KeyPreview = $true
            $form.add_KeyDown({
                param($sender, $e)
                if ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::Enter) { $copyButton.PerformClick(); $e.SuppressKeyPress = $true }
            }.GetNewClosure())
            $form.add_Shown({ $editor.Focus(); $editor.Select(0, 0) }.GetNewClosure())
        }

        $result = $form.ShowDialog()

        if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
            if ($rich) {
                $script:editedText = $Data
                if ($state.Edited -or $editor.Modified) {
                    $converted = ConvertFrom-RichText -Rtf $editor.Rtf
                    $script:editedText = $converted.Text
                    $script:editedHtml = $converted.Html
                    $script:editedRtf = $converted.Rtf
                }
                $script:pasteFormats = @($checks.Keys | Where-Object { $checks[$_].Checked -and $checks[$_].Enabled })
            }
            else {
                $script:editedText = $textBox.Text
            }
            return $true
        }
        return $false
    }
    catch {
        # Fallback to a console prompt if the form cannot be created
        Write-Host "`n=== PASTE REQUEST ===" -ForegroundColor Yellow
        Write-Host "From: $RemoteEndpoint" -ForegroundColor Cyan
        Write-Host "Length: $($Data.Length) characters" -ForegroundColor Cyan
        if ($rich) { Write-Host "Formatted: HTML and RTF copies come with it; this prompt copies the plain text only" -ForegroundColor Cyan }
        Write-Host "Content:" -ForegroundColor Cyan
        Write-Host $Data -ForegroundColor White
        Write-Host "===================" -ForegroundColor Yellow

        do {
            $response = Read-Host "Copy to clipboard? (y/n)"
        } while ($response -notmatch '^[yn]$')

        if ($response -eq 'y') {
            $script:editedText = $Data
            $script:pasteFormats = @('text')
            return $true
        }
        return $false
    }
}

function Add-ApprovalDelay {
    # Keeps the approving button disabled for the first second the dialog is up, so a key
    # press already on its way (the user was typing elsewhere) cannot approve it. Returns a
    # table whose Open entry turns true once the second has passed. -CanEnable decides
    # whether the button may be enabled then; -FocusButton moves focus to it when it is.
    param(
        [System.Windows.Forms.Form]$Form,
        [System.Windows.Forms.Button]$Button,
        [scriptblock]$CanEnable,
        [switch]$FocusButton
    )

    $gate = @{ Open = $false }
    $Button.Enabled = $false
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 1000
    $focus = [bool]$FocusButton
    # Closures only read these captured objects or change their properties
    $timer.add_Tick({
        $timer.Stop()
        $gate.Open = $true
        $Button.Enabled = if ($CanEnable) { [bool](& $CanEnable) } else { $true }
        if ($focus -and $Button.Enabled) { $Button.Focus() | Out-Null }
    }.GetNewClosure())
    $Form.add_Shown({ $timer.Start() }.GetNewClosure())
    $Form.add_FormClosed({ $timer.Stop(); $timer.Dispose() }.GetNewClosure())
    return $gate
}

function Show-ApprovalDialog {
    # Yes/No dialog for a client request. Normal requests default to Yes; -Danger shows a
    # red warning and defaults to No. Either way Yes cannot be pressed for the first second.
    # Falls back to a console prompt if the form cannot be shown.
    param(
        [string]$Title,
        [string]$Message,
        [string]$Detail,
        [string]$YesText = "Yes",
        [string]$NoText = "No",
        [switch]$Danger
    )

    try {
        Add-Type -AssemblyName System.Windows.Forms
        Add-Type -AssemblyName System.Drawing

        $form = New-Object System.Windows.Forms.Form
        $form.Text = $Title
        $form.Size = New-Object System.Drawing.Size(560, 290)
        $form.StartPosition = "CenterScreen"
        $form.TopMost = $true
        $form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
        $form.MaximizeBox = $false
        $form.MinimizeBox = $false
        $form.Icon = if ($Danger) { [System.Drawing.SystemIcons]::Warning } else { [System.Drawing.SystemIcons]::Question }

        $label = New-Object System.Windows.Forms.Label
        $label.Location = New-Object System.Drawing.Point(12, 12)
        $label.Size = New-Object System.Drawing.Size(520, 95)
        $label.Text = $Message
        if ($Danger) {
            $label.ForeColor = [System.Drawing.Color]::DarkRed
            $label.Font = New-Object System.Drawing.Font("Segoe UI", 9.5, [System.Drawing.FontStyle]::Bold)
        }
        $form.Controls.Add($label)

        # The full path or URL, scrollable, so nothing hides past the edge of the dialog
        $detailBox = New-Object System.Windows.Forms.TextBox
        $detailBox.Location = New-Object System.Drawing.Point(12, 110)
        $detailBox.Size = New-Object System.Drawing.Size(520, 80)
        $detailBox.Multiline = $true
        $detailBox.ReadOnly = $true
        $detailBox.WordWrap = $true
        $detailBox.ScrollBars = "Vertical"
        $detailBox.TabStop = $false
        $detailBox.Text = $Detail
        if ($Danger) { $detailBox.BackColor = [System.Drawing.Color]::MistyRose }
        $form.Controls.Add($detailBox)

        $yesButton = New-Object System.Windows.Forms.Button
        $yesButton.Location = New-Object System.Drawing.Point(312, 205)
        $yesButton.Size = New-Object System.Drawing.Size(105, 30)
        $yesButton.Text = $YesText
        $yesButton.DialogResult = [System.Windows.Forms.DialogResult]::Yes

        $noButton = New-Object System.Windows.Forms.Button
        $noButton.Location = New-Object System.Drawing.Point(427, 205)
        $noButton.Size = New-Object System.Drawing.Size(105, 30)
        $noButton.Text = $NoText
        $noButton.DialogResult = [System.Windows.Forms.DialogResult]::No

        $form.Controls.Add($yesButton)
        $form.Controls.Add($noButton)
        $form.CancelButton = $noButton
        if ($Danger) {
            $form.AcceptButton = $noButton
            $form.ActiveControl = $noButton
            Add-ApprovalDelay -Form $form -Button $yesButton | Out-Null
        }
        else {
            $form.AcceptButton = $yesButton
            # Focus waits on the (read-only) detail box, not on No, until Yes is enabled and focused
            $form.ActiveControl = $detailBox
            Add-ApprovalDelay -Form $form -Button $yesButton -FocusButton | Out-Null
        }
        $form.add_Shown({ $form.Activate(); Set-WindowForeground -Handle $form.Handle }.GetNewClosure())

        $result = $form.ShowDialog()
        $form.Dispose()
        return ($result -eq [System.Windows.Forms.DialogResult]::Yes)
    }
    catch {
        Write-Host "`n=== $Title ===" -ForegroundColor Yellow
        Write-Host $Message -ForegroundColor $(if ($Danger) { 'Red' } else { 'Cyan' })
        Write-Host $Detail -ForegroundColor White
        do {
            $response = Read-Host "$($YesText)? (y/n)"
        } while ($response -notmatch '^[yn]$')
        return ($response -eq 'y')
    }
}

function Show-FileExplorerDialog {
    param([string]$Path, [string]$RemoteEndpoint)

    $what = if (Test-Path -LiteralPath $Path -PathType Leaf) { "show this file in File Explorer" } else { "open this location in File Explorer" }
    return (Show-ApprovalDialog -Title "Net Paste - File Explorer Request" -Detail $Path `
        -Message "File Explorer request received from $RemoteEndpoint.`n`nDo you want to $($what)?")
}

# Types that run a program, script or shell handler when opened, rather than showing a document
$script:DangerousExtensions = @(
    'exe', 'com', 'bat', 'cmd', 'ps1', 'psm1', 'psd1', 'ps1xml', 'psc1', 'pssc', 'vbs', 'vbe', 'vb',
    'js', 'jse', 'wsf', 'wsh', 'wsc', 'msi', 'msp', 'mst', 'scr', 'pif', 'lnk', 'url', 'hta', 'cpl',
    'reg', 'jar', 'appref-ms', 'application', 'library-ms', 'search-ms', 'searchconnector-ms',
    'settingcontent-ms', 'msc', 'gadget', 'inf', 'scf', 'chm', 'xbap', 'vsto', 'appx', 'appxbundle',
    'msix', 'msixbundle', 'diagcab', 'website', 'shs', 'sct', 'xll', 'msh', 'msh1', 'msh2', 'mshxml',
    'ins', 'isp', 'job', 'ws', 'theme', 'themepack', 'desktopthemepackfile', 'mof', 'printerexport'
)

function Test-DangerousFileType {
    param([string]$Path)
    # Windows ignores trailing dots and spaces, so "x.exe." opens as x.exe
    $name = [System.IO.Path]::GetFileName($Path.TrimEnd('.', ' '))
    $extension = [System.IO.Path]::GetExtension($name).TrimStart('.').ToLowerInvariant()
    return ($extension -and $script:DangerousExtensions -contains $extension)
}

function Show-FileOpenDialog {
    param([string]$Path, [string]$RemoteEndpoint)

    if (Test-DangerousFileType -Path $Path) {
        return (Show-ApprovalDialog -Title "Net Paste - WARNING: this file runs a program" -Detail $Path -Danger `
            -YesText "Run it" -NoText "Don't open" `
            -Message "$RemoteEndpoint asks to open a file that RUNS A PROGRAM on this PC (a program, script or shortcut), not a document.`n`nOpen it only if you expected exactly this file and trust it.")
    }
    return (Show-ApprovalDialog -Title "Net Paste - File Open Request" -Detail $Path `
        -Message "File open request received from $RemoteEndpoint.`n`nDo you want to open this file with its default application?")
}

function Open-File {
    param([string]$WindowsPath)

    try {
        if (Test-Path -LiteralPath $WindowsPath) {
            # ShellExecute directly: Start-Process -FilePath treats [ ] as wildcards
            $info = New-Object System.Diagnostics.ProcessStartInfo
            $info.FileName = $WindowsPath
            $info.UseShellExecute = $true
            [System.Diagnostics.Process]::Start($info) | Out-Null
            return $true
        } else {
            Write-Host "File not found: $WindowsPath" -ForegroundColor Yellow
            return $false
        }
    }
    catch {
        Write-Host "Could not open $($WindowsPath): $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}

function Test-WebUrl {
    # True for an absolute http, https or mailto URL. Anything else (another scheme, a bare
    # path, a UNC path) can start a program or make Windows send credentials to a host.
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url) -or $Url -match '[\x00-\x1f\x7f]') { return $false }
    if ($Url.StartsWith('\\') -or $Url.StartsWith('//')) { return $false }
    $uri = $null
    if (-not [System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$uri)) { return $false }
    if ($uri.Scheme -notin @('http', 'https', 'mailto')) { return $false }
    # The parsed scheme must be what the string starts with (no leading tricks)
    return $Url.TrimStart().StartsWith("$($uri.Scheme):", [System.StringComparison]::OrdinalIgnoreCase)
}

function Show-UrlOpenDialog {
    param([string]$Url, [string]$RemoteEndpoint)

    if (-not (Test-WebUrl -Url $Url)) {
        return (Show-ApprovalDialog -Title "Net Paste - WARNING: not a web link" -Detail $Url -Danger `
            -YesText "Open anyway" -NoText "Don't open" `
            -Message "$RemoteEndpoint asks to open something that is NOT an http, https or mailto link.`n`nOpening it may RUN A PROGRAM on this PC or SEND YOUR WINDOWS CREDENTIALS to another computer. Open it only if you know exactly what it is.")
    }
    return (Show-ApprovalDialog -Title "Net Paste - URL Open Request" -Detail $Url `
        -Message "URL open request received from $RemoteEndpoint.`n`nDo you want to open this URL in your default browser?")
}

function Open-Url {
    param([string]$Url)

    try {
        # Open URL in default browser (ShellExecute, as Start-Process did)
        $info = New-Object System.Diagnostics.ProcessStartInfo
        $info.FileName = $Url
        $info.UseShellExecute = $true
        [System.Diagnostics.Process]::Start($info) | Out-Null
        return $true
    }
    catch {
        Write-Host "Could not open URL: $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}

function Test-VSCodeSafePath {
    # code is code.cmd, run through cmd.exe: these characters would let a path break out of
    # its quotes or expand variables there, so such paths are refused
    param([string]$Path)
    return -not ([string]::IsNullOrEmpty($Path) -or $Path -match '["%^&|<>\x00-\x1f\x7f]')
}

function Open-InVSCode {
    param([string]$Path)
    try {
        if (-not (Test-VSCodeSafePath -Path $Path)) {
            throw "path contains characters that are unsafe to pass to code.cmd"
        }
        # Check if VS Code is available
        $codePath = Get-Command code -ErrorAction SilentlyContinue
        if (-not $codePath) {
            Write-Host "VS Code not found in PATH" -ForegroundColor Yellow
            return $false
        }
        
        # WSL share paths open through the WSL extension (code --remote wsl+<distro> /linux/path),
        # which avoids VS Code's UNC host allowlist and runs tools inside WSL
        if ($Path -match '^\\\\(?:wsl\.localhost|wsl\$)\\(?<distro>[^\\]+)(?<rest>.*)$') {
            $linuxPath = $Matches['rest'] -replace '\\', '/'
            if (-not $linuxPath) { $linuxPath = "/" }
            Start-Process "code" -ArgumentList "--remote `"wsl+$($Matches['distro'])`" `"$linuxPath`"" -NoNewWindow
        }
        else {
            Start-Process "code" -ArgumentList "`"$Path`"" -NoNewWindow
        }
        Write-Host "Opened in VS Code: $Path" -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host "Failed to open in VS Code: $_" -ForegroundColor Red
        return $false
    }
}

function Show-VSCodeDialog {
    param([string]$Path, [string]$RemoteEndpoint)
    
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "Open in VS Code - NetPaste"
    $form.Size = New-Object System.Drawing.Size(500, 200)
    $form.StartPosition = "CenterScreen"
    $form.TopMost = $true
    
    # Info label
    $label = New-Object System.Windows.Forms.Label
    $label.Location = New-Object System.Drawing.Point(10, 20)
    $label.Size = New-Object System.Drawing.Size(460, 40)
    $label.Text = "Request from $RemoteEndpoint to open in VS Code:`n$Path"
    $form.Controls.Add($label)
    
    # Path textbox
    $textBox = New-Object System.Windows.Forms.TextBox
    $textBox.Location = New-Object System.Drawing.Point(10, 70)
    $textBox.Size = New-Object System.Drawing.Size(460, 20)
    $textBox.Text = $Path
    $textBox.ReadOnly = $true
    $form.Controls.Add($textBox)
    
    # Open button
    $openButton = New-Object System.Windows.Forms.Button
    $openButton.Location = New-Object System.Drawing.Point(150, 110)
    $openButton.Size = New-Object System.Drawing.Size(100, 30)
    $openButton.Text = "Open"
    $openButton.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $form.Controls.Add($openButton)
    
    # Cancel button
    $cancelButton = New-Object System.Windows.Forms.Button
    $cancelButton.Location = New-Object System.Drawing.Point(260, 110)
    $cancelButton.Size = New-Object System.Drawing.Size(100, 30)
    $cancelButton.Text = "Cancel"
    $cancelButton.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $form.Controls.Add($cancelButton)
    
    $form.AcceptButton = $openButton
    $form.CancelButton = $cancelButton
    Add-ApprovalDelay -Form $form -Button $openButton -FocusButton | Out-Null
    
    $result = $form.ShowDialog()
    $form.Dispose()
    return ($result -eq [System.Windows.Forms.DialogResult]::OK)
}

function Show-NotificationDialog {
    param([string]$Message, [string]$RemoteEndpoint)
    
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    
    # Create form
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "NetPaste Notification"
    $form.Size = New-Object System.Drawing.Size(500, 300)
    $form.StartPosition = "CenterScreen"
    $form.TopMost = $true
    $form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::Sizable
    $form.Icon = [System.Drawing.SystemIcons]::Information
    
    # Create label for header
    $headerLabel = New-Object System.Windows.Forms.Label
    $headerLabel.Location = New-Object System.Drawing.Point(10, 10)
    $headerLabel.Size = New-Object System.Drawing.Size(460, 30)
    $headerLabel.Font = New-Object System.Drawing.Font("Segoe UI", 10, [System.Drawing.FontStyle]::Bold)
    $headerLabel.Text = "Notification from $RemoteEndpoint"
    
    # Create RichTextBox for message
    $textBox = New-Object System.Windows.Forms.RichTextBox
    $textBox.Location = New-Object System.Drawing.Point(10, 45)
    $textBox.Size = New-Object System.Drawing.Size(460, 150)
    $textBox.Font = New-Object System.Drawing.Font("Cascadia Code", 10)
    if (-not $textBox.Font.Name.Contains("Cascadia")) {
        $textBox.Font = New-Object System.Drawing.Font("Consolas", 10)
    }
    $textBox.Text = $Message
    $textBox.ReadOnly = $true
    $textBox.BorderStyle = [System.Windows.Forms.BorderStyle]::Fixed3D
    $textBox.BackColor = [System.Drawing.Color]::White
    $textBox.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor 
                     [System.Windows.Forms.AnchorStyles]::Bottom -bor 
                     [System.Windows.Forms.AnchorStyles]::Left -bor 
                     [System.Windows.Forms.AnchorStyles]::Right
    
    # Create Copy button
    $copyButton = New-Object System.Windows.Forms.Button
    $copyButton.Location = New-Object System.Drawing.Point(250, 210)
    $copyButton.Size = New-Object System.Drawing.Size(110, 30)
    $copyButton.Text = "Copy to Clipboard"
    $copyButton.Anchor = [System.Windows.Forms.AnchorStyles]::Bottom -bor 
                         [System.Windows.Forms.AnchorStyles]::Right
    $copyButton.Add_Click({
        [System.Windows.Forms.Clipboard]::SetText($Message)
        $form.Close()
    })
    
    # Create OK button
    $okButton = New-Object System.Windows.Forms.Button
    $okButton.Location = New-Object System.Drawing.Point(370, 210)
    $okButton.Size = New-Object System.Drawing.Size(100, 30)
    $okButton.Text = "OK"
    $okButton.Anchor = [System.Windows.Forms.AnchorStyles]::Bottom -bor 
                       [System.Windows.Forms.AnchorStyles]::Right
    $okButton.Add_Click({ $form.Close() })
    
    # Add controls to form
    $form.Controls.Add($headerLabel)
    $form.Controls.Add($textBox)
    $form.Controls.Add($copyButton)
    $form.Controls.Add($okButton)
    
    # Show the form
    $form.ShowDialog() | Out-Null
}

function Show-TextInputDialog {
    param([string]$Prompt, [string]$RemoteEndpoint)

    try {
        # Create a Windows Forms dialog for text input
        Add-Type -AssemblyName System.Windows.Forms
        Add-Type -AssemblyName System.Drawing

        # Create form
        $form = New-Object System.Windows.Forms.Form
        $form.Text = "NetPaste - Text Input from $RemoteEndpoint"
        $form.Size = New-Object System.Drawing.Size(600, 400)
        $form.StartPosition = "CenterScreen"
        $form.TopMost = $true
        $form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::Sizable

        # Create label
        $label = New-Object System.Windows.Forms.Label
        $label.Location = New-Object System.Drawing.Point(10, 10)
        $label.Size = New-Object System.Drawing.Size(560, 30)
        $label.Text = $Prompt

        # Create textbox
        $textBox = New-Object System.Windows.Forms.RichTextBox
        $textBox.Location = New-Object System.Drawing.Point(10, 45)
        $textBox.Size = New-Object System.Drawing.Size(560, 270)
        $textBox.Multiline = $true
        $textBox.AcceptsTab = $true
        $textBox.ScrollBars = "Both"
        $textBox.Font = New-Object System.Drawing.Font("Consolas", 11)
        $textBox.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor
                         [System.Windows.Forms.AnchorStyles]::Bottom -bor
                         [System.Windows.Forms.AnchorStyles]::Left -bor
                         [System.Windows.Forms.AnchorStyles]::Right

        # Create OK button
        $okButton = New-Object System.Windows.Forms.Button
        $okButton.Location = New-Object System.Drawing.Point(400, 325)
        $okButton.Size = New-Object System.Drawing.Size(80, 30)
        $okButton.Text = "OK"
        $okButton.Anchor = [System.Windows.Forms.AnchorStyles]::Bottom -bor
                           [System.Windows.Forms.AnchorStyles]::Right
        $okButton.DialogResult = [System.Windows.Forms.DialogResult]::OK

        # Create Cancel button
        $cancelButton = New-Object System.Windows.Forms.Button
        $cancelButton.Location = New-Object System.Drawing.Point(490, 325)
        $cancelButton.Size = New-Object System.Drawing.Size(80, 30)
        $cancelButton.Text = "Cancel"
        $cancelButton.Anchor = [System.Windows.Forms.AnchorStyles]::Bottom -bor
                               [System.Windows.Forms.AnchorStyles]::Right
        $cancelButton.DialogResult = [System.Windows.Forms.DialogResult]::Cancel

        # Add controls to form
        $form.Controls.Add($label)
        $form.Controls.Add($textBox)
        $form.Controls.Add($okButton)
        $form.Controls.Add($cancelButton)
        $form.AcceptButton = $okButton
        $form.CancelButton = $cancelButton

        # Show dialog and get result
        $result = $form.ShowDialog()

        if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
            return @{success = $true; text = $textBox.Text}
        }
        return @{success = $false; cancelled = $true}
    }
    catch {
        # Fallback to console input
        Write-Host "`n=== TEXT INPUT REQUEST ===" -ForegroundColor Yellow
        Write-Host "From: $RemoteEndpoint" -ForegroundColor Cyan
        Write-Host "Prompt: $Prompt" -ForegroundColor Cyan
        Write-Host "Enter text (end with Ctrl+Z on a new line):" -ForegroundColor Yellow

        $inputText = @()
        while ($true) {
            $line = Read-Host
            if ($line -eq $null) { break }
            $inputText += $line
        }

        return @{success = $true; text = ($inputText -join "`n")}
    }
}

function Show-FilePickerDialog {
    param([string]$RemoteEndpoint)

    try {
        # Create OpenFileDialog
        Add-Type -AssemblyName System.Windows.Forms

        $openFileDialog = New-Object System.Windows.Forms.OpenFileDialog
        $openFileDialog.Title = "NetPaste - Select File to Send to $RemoteEndpoint"
        $openFileDialog.Filter = "All Files (*.*)|*.*"
        $openFileDialog.InitialDirectory = [Environment]::GetFolderPath('MyDocuments')

        $result = $openFileDialog.ShowDialog()

        if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
            $filePath = $openFileDialog.FileName

            # Read file and encode as base64
            try {
                $size = (New-Object System.IO.FileInfo($filePath)).Length
                if ($size -gt $script:MaxFileBytes) {
                    $message = "The file is $([Math]::Round($size / 1MB, 1)) MB; NetPaste sends files up to $([Math]::Round($script:MaxFileBytes / 1MB)) MB"
                    Write-Host $message -ForegroundColor Red
                    return @{success = $false; error = $message}
                }
                $fileBytes = [System.IO.File]::ReadAllBytes($filePath)
                $base64Content = [Convert]::ToBase64String($fileBytes)
                $fileName = [System.IO.Path]::GetFileName($filePath)

                return @{
                    success = $true
                    filename = $fileName
                    content = $base64Content
                    filepath = $filePath
                }
            }
            catch {
                Write-Host "Error reading file: $_" -ForegroundColor Red
                return @{success = $false; error = "Failed to read file: $_"}
            }
        }
        return @{success = $false; cancelled = $true}
    }
    catch {
        Write-Host "Error showing file picker: $_" -ForegroundColor Red
        return @{success = $false; error = "Failed to show file picker: $_"}
    }
}

function Show-Notification {
    param([string]$Message, [string]$RemoteEndpoint)

    try {
        Write-Host "Notification from $RemoteEndpoint ($($Message.Length) characters)" -ForegroundColor Cyan
        
        # Use the existing tray icon if available for balloon tip; clicking it opens the message
        if ($script:notifyIcon) {
            $script:balloonAction = @{ Kind = 'notification'; Message = $Message; RemoteEndpoint = $RemoteEndpoint }
            $script:notifyIcon.ShowBalloonTip(
                10000,  # Duration in milliseconds
                "NetPaste Notification", 
                "Click to view message from $RemoteEndpoint", 
                [System.Windows.Forms.ToolTipIcon]::Info
            )
            Write-Host "Notification shown - click balloon to view message" -ForegroundColor Green
            return $true
        }
        else {
            # If no tray icon, show dialog directly
            Show-NotificationDialog -Message $Message -RemoteEndpoint $RemoteEndpoint
            return $true
        }
    }
    catch {
        Write-Host "Error showing notification: $_" -ForegroundColor Red
        return $false
    }
}

function Find-SshfsMount {
    <#
    .SYNOPSIS
        Finds SSHFS mounts from both network mappings and running processes.
    .DESCRIPTION
        This function searches for SSHFS mounts in two places:
        1. The output of the 'net use' command, which lists standard network drive mappings.
        2. The command line of any running 'sshfs.exe' processes, for direct WinFsp mounts.
        It returns custom objects containing the drive letter, the host as written in the mount
        (IP address or hostname), the IP addresses that host resolves to, and the source of the information.
    .PARAMETER IPAddress
        An optional IP address or hostname to filter the results. Wildcards are supported.
    #>
    param (
        [string]$IPAddress
    )

    $mounts = @()

    # Method 1: Check 'net use' for standard network mappings. net.exe is called by full path with
    # stderr captured, so a failure becomes one warning with the real message and exit code instead
    # of net.exe's usage text spilling into the console.
    try {
        $netExe = Join-Path $env:windir 'System32\net.exe'
        $netUseOutput = @(& $netExe use 2>&1)
        if ($LASTEXITCODE -ne 0) {
            $firstLine = @($netUseOutput | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) | Select-Object -First 1
            Write-Warning "'net use' failed with exit code $LASTEXITCODE ($firstLine). Skipping network mappings."
            $netUseOutput = @()
        }
        foreach ($line in $netUseOutput) {
            # Regex to find a drive letter and an SSHFS-Win UNC path: \\sshfs\ (home-relative),
            # \\sshfs.r\ (root-relative), and the key-auth variants \\sshfs.k\ and \\sshfs.kr\
            if ("$line" -match '([A-Z]:)\s+\\\\sshfs(?:\.(?:kr|k|r))?\\(?<user>[^@\\]+)@(?<host>[\d\.\w\-]+)') {
                $mounts += New-SshfsMountEntry -DriveLetter $Matches[1] -RemoteHost $Matches['host'] -Source "net use"
            }
        }
    }
    catch {
        Write-Warning "Could not query 'net use': $($_.Exception.Message). Skipping network mappings."
    }

    # Method 2: Check running sshfs.exe processes for direct mounts
    try {
        $sshfsProcesses = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'sshfs.exe'" -ErrorAction Stop)

        foreach ($process in $sshfsProcesses) {
            if (-not $process.CommandLine) {
                # Happens when sshfs.exe runs elevated and this server does not
                Write-Warning "sshfs.exe (PID $($process.ProcessId)) is running but its command line is not readable; cannot match it to a client."
                continue
            }
            # Regex to find user@host:/... and a drive letter like F:
            if ($process.CommandLine -match '(?<user>[^@\s]+)@(?<host>[\d\.\w\-]+):\/.*?\s(?<drive>[A-Z]:)') {
                $mounts += New-SshfsMountEntry -DriveLetter $Matches['drive'] -RemoteHost $Matches['host'] -Source "sshfs.exe"
            }
            else {
                Write-Warning "sshfs.exe (PID $($process.ProcessId)) command line not understood: $($process.CommandLine)"
            }
        }
    }
    catch {
        Write-Warning "Could not query Win32_Process: $($_.Exception.Message). Skipping sshfs.exe processes."
    }

    # Filter results if an IPAddress was provided
    if ($PSBoundParameters.ContainsKey('IPAddress')) {
        $mounts | Where-Object { $_.IPAddress -like $IPAddress -or $_.Addresses -contains $IPAddress }
    }
    else {
        $mounts
    }
}

function New-SshfsMountEntry {
    <#
    .SYNOPSIS
        Builds a mount record for Find-SshfsMount. The mount may name the remote box by IP or by
        hostname, while clients are matched by their source IP, so hostnames are resolved here
        (once per scan; the result is cached with the mount list).
    #>
    param([string]$DriveLetter, [string]$RemoteHost, [string]$Source)

    $addresses = @()
    $parsed = $null
    if ([System.Net.IPAddress]::TryParse($RemoteHost, [ref]$parsed)) {
        $addresses = @($parsed.ToString())
    }
    else {
        try {
            $addresses = @([System.Net.Dns]::GetHostAddresses($RemoteHost) | ForEach-Object { $_.ToString() })
        }
        catch {
            Write-Warning "Could not resolve SSHFS mount host '$RemoteHost': $($_.Exception.Message)"
        }
    }

    [PSCustomObject]@{
        DriveLetter = $DriveLetter
        IPAddress   = $RemoteHost
        Addresses   = $addresses
        Source      = $Source
    }
}

# Cache for SSHFS mount detection to avoid repeated lookups
$script:SshfsMountCache = $null
$script:SshfsCacheTime = $null

function Get-SshfsDriveLetter {
    param([string]$RemoteIP)

    # Extract IP from remote endpoint (remove port) before any lookups
    if ($RemoteIP -match '^([^:]+):\d+$') {
        $RemoteIP = $Matches[1]
    }

    # A mount matches if it names the client's IP directly or by a hostname that resolves to it
    $matchesClient = { $_.IPAddress -eq $RemoteIP -or $_.Addresses -contains $RemoteIP }

    # Use cache if it's less than 5 minutes old
    if ($script:SshfsMountCache -and $script:SshfsCacheTime -and
        ((Get-Date) - $script:SshfsCacheTime).TotalMinutes -lt 5) {
        $mount = $script:SshfsMountCache | Where-Object -FilterScript $matchesClient | Select-Object -First 1
        if ($mount) {
            return $mount.DriveLetter
        }
    }

    # Refresh cache
    $script:SshfsMountCache = @(Find-SshfsMount)
    $script:SshfsCacheTime = Get-Date

    # Find mount for this IP
    $mount = $script:SshfsMountCache | Where-Object -FilterScript $matchesClient | Select-Object -First 1

    if ($mount) {
        $via = if ($mount.IPAddress -ne $RemoteIP) { " (mounted as $($mount.IPAddress))" } else { "" }
        Write-Host "Found SSHFS mount for $RemoteIP on drive $($mount.DriveLetter)$via" -ForegroundColor Green
        return $mount.DriveLetter
    }
    else {
        # Default to F: if no mount found (backward compatibility). Say what was seen so a
        # mismatch (wrong host, unreadable process, failed 'net use') is visible from the console.
        if ($script:SshfsMountCache) {
            $seen = ($script:SshfsMountCache | ForEach-Object { "$($_.DriveLetter) -> $($_.IPAddress) via $($_.Source)" }) -join '; '
            Write-Host "No SSHFS mount found for $RemoteIP (mounts seen: $seen), defaulting to F:" -ForegroundColor Yellow
        }
        else {
            Write-Host "No SSHFS mount found for $RemoteIP (no SSHFS mappings or sshfs.exe processes visible), defaulting to F:" -ForegroundColor Yellow
        }
        Write-Warning ("GUESSING DRIVE F: for client $RemoteIP. No SSHFS mount matches this client, so its path " +
            "is looked up on F:, which may be a local disk or another machine's mount. Check the dialog's path before approving.")
        return "F:"
    }
}

function Get-MessageData {
    # A message is one JSON object with a string "type"; anything else returns $null
    # (a JSON array would otherwise run one handler per element). Strings are kept as sent.
    param([string]$Data)
    
    try {
        $msg = ConvertFrom-JsonObject -Json $Data
    }
    catch {
        return $null
    }
    if ($msg.type -isnot [string] -or -not $msg.type) { return $null }
    return $msg
}

function Convert-UnixToWindowsPath {
    param(
        [string]$UnixPath,
        [string]$RemoteEndpoint = $null
    )

    # Remove trailing slash if present (causes explorer to fail)
    $UnixPath = $UnixPath.TrimEnd('/')

    # Remove leading slash if present
    if ($UnixPath.StartsWith("/")) {
        $UnixPath = $UnixPath.Substring(1)
    }

    # Get the appropriate drive letter based on the remote IP
    $driveLetter = if ($RemoteEndpoint) {
        Get-SshfsDriveLetter -RemoteIP $RemoteEndpoint
    } else {
        "F:"  # Default fallback
    }

    # Convert to Windows path with detected drive. A file stays a file path: Open-FileExplorer
    # shows it selected in its folder instead of opening it.
    $windowsPath = "$driveLetter\$($UnixPath -replace "/", "\")"

    return $windowsPath
}

function Convert-UnixToWindowsFilePath {
    param(
        [string]$UnixPath,
        [string]$RemoteEndpoint = $null
    )

    # Remove trailing slash if present (causes file open to fail)
    $UnixPath = $UnixPath.TrimEnd('/')

    # Remove leading slash if present
    if ($UnixPath.StartsWith("/")) {
        $UnixPath = $UnixPath.Substring(1)
    }

    # Get the appropriate drive letter based on the remote IP
    $driveLetter = if ($RemoteEndpoint) {
        Get-SshfsDriveLetter -RemoteIP $RemoteEndpoint
    } else {
        "F:"  # Default fallback
    }

    # Convert to Windows path with detected drive
    $windowsPath = "$driveLetter\$($UnixPath -replace "/", "\")"

    return $windowsPath
}

function Test-AllowedWindowsPath {
    <#
    .SYNOPSIS
        Checks a Windows-style path sent by a local WSL client (windows_path).
        Allows drive paths (C:\...) and WSL shares (\\wsl.localhost\<distro>\..., \\wsl$\<distro>\...).
        Any other UNC path is refused: opening \\host\share would make Windows authenticate to that host.
    #>
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path) -or $Path.Contains("`0")) { return $false }
    if ($Path -match '(^|[\\/])\.\.([\\/]|$)') { return $false }
    return ($Path -match '^[A-Za-z]:\\' -or $Path -match '^\\\\(wsl\.localhost|wsl\$)\\[^\\]+')
}

function Test-LocalWslClient {
    <#
    .SYNOPSIS
        True if the connection comes from this Windows machine, i.e. a WSL client on this box:
        loopback or one of this machine's own addresses (WSL mirrored networking), or an address
        in the subnet of a "vEthernet (WSL...)" adapter (WSL NAT networking).
        Clients on other machines, including WSL on another box, return false.
    #>
    param([string]$RemoteEndpoint)

    $ipText = if ($RemoteEndpoint -match '^\[?(?<ip>.+?)\]?:\d+$') { $Matches['ip'] } else { $RemoteEndpoint }
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($ipText, [ref]$ip)) { return $false }
    if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
    if ([System.Net.IPAddress]::IsLoopback($ip)) { return $true }

    try {
        foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            $isWslAdapter = $nic.Name -like '*WSL*'
            foreach ($addr in $nic.GetIPProperties().UnicastAddresses) {
                if ($addr.Address.Equals($ip)) { return $true }
                if ($isWslAdapter -and $addr.Address.AddressFamily -eq 'InterNetwork' -and
                    $ip.AddressFamily -eq 'InterNetwork' -and $addr.IPv4Mask) {
                    $mask = $addr.IPv4Mask.GetAddressBytes()
                    $local = $addr.Address.GetAddressBytes()
                    $remote = $ip.GetAddressBytes()
                    $sameSubnet = $true
                    for ($k = 0; $k -lt 4; $k++) {
                        if (($local[$k] -band $mask[$k]) -ne ($remote[$k] -band $mask[$k])) { $sameSubnet = $false; break }
                    }
                    if ($sameSubnet) { return $true }
                }
            }
        }
    }
    catch {
        Write-Warning "Could not enumerate network adapters: $_"
    }
    return $false
}

function Get-ClientWindowsPath {
    <#
    .SYNOPSIS
        Resolves the path in an explorer/open_file/vscode message to a Windows path.
        WSL clients also send windows_path (from wslpath -w). It is used only when the client
        runs on this machine; otherwise the Unix path is mapped onto the client's SSHFS drive
        as usual. Returns $null if the path is refused.
    #>
    param($MessageData, [string]$RemoteEndpoint, [switch]$Directory)

    if ($MessageData.windows_path) {
        if (Test-LocalWslClient -RemoteEndpoint $RemoteEndpoint) {
            $windowsPath = [string]$MessageData.windows_path
            if (-not (Test-AllowedWindowsPath -Path $windowsPath)) {
                Write-Host "Rejected Windows path from $RemoteEndpoint`: $windowsPath" -ForegroundColor Red
                return $null
            }
            # A file path is kept: Open-FileExplorer selects files instead of opening them
            return $windowsPath
        }
        Write-Host "Client $RemoteEndpoint is WSL on another machine; using SSHFS path translation" -ForegroundColor Yellow
    }

    if ($Directory) {
        return Convert-UnixToWindowsPath -UnixPath $MessageData.path -RemoteEndpoint $RemoteEndpoint
    }
    return Convert-UnixToWindowsFilePath -UnixPath $MessageData.path -RemoteEndpoint $RemoteEndpoint
}

function Open-FileExplorer {
    param([string]$WindowsPath)

    try {
        # Snapshot existing explorer window handles before launch
        $shell = New-Object -ComObject "Shell.Application"
        $beforeHwnds = @($shell.Windows() | ForEach-Object { $_.HWND })

        # Launch explorer (works for both local and network paths). A folder is opened; a file
        # is only shown, selected in its folder (explorer.exe <file> would run it). Both tests
        # use -LiteralPath so [ ] in names are not wildcards; a path that is neither is refused.
        if ($WindowsPath.Contains('"')) {
            Write-Host "Refused explorer path with a quote: $WindowsPath" -ForegroundColor Red
            return $false
        }
        if (Test-Path -LiteralPath $WindowsPath -PathType Container) {
            Start-Process -FilePath "explorer.exe" -ArgumentList "`"$WindowsPath`""
        }
        elseif (Test-Path -LiteralPath $WindowsPath -PathType Leaf) {
            Start-Process -FilePath "explorer.exe" -ArgumentList "/select,`"$WindowsPath`""
        }
        else {
            Write-Host "Path not found: $WindowsPath" -ForegroundColor Yellow
            Show-TrayBalloon -Title "NetPaste" -Text "Path not found: $WindowsPath" -Icon Warning
            return $false
        }

        # Poll for the new window (up to 3 seconds)
        $newHwnd = $null
        for ($i = 0; $i -lt 30; $i++) {
            Start-Sleep -Milliseconds 100
            $afterHwnds = @($shell.Windows() | ForEach-Object { $_.HWND })
            $newHwnds = $afterHwnds | Where-Object { $_ -notin $beforeHwnds }
            if ($newHwnds) {
                $newHwnd = $newHwnds | Select-Object -First 1
                break
            }
        }

        if ($newHwnd) {
            Set-WindowForeground -Handle ([IntPtr]$newHwnd)
        }

        return $true
    }
    catch {
        return $false
    }
}

function New-ClipboardHtml {
    # The clipboard's "HTML Format" (CF_HTML): an ASCII header giving byte offsets,
    # counted in UTF-8, of the document and of the fragment inside it
    param([string]$Fragment)

    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $prefix = "<html><head><meta charset=`"utf-8`"></head><body>`r`n<!--StartFragment-->"
    $suffix = "<!--EndFragment-->`r`n</body></html>"
    $header = "Version:0.9`r`nStartHTML:{0:D10}`r`nEndHTML:{1:D10}`r`nStartFragment:{2:D10}`r`nEndFragment:{3:D10}`r`n"
    $startHtml = $utf8.GetByteCount(($header -f 0, 0, 0, 0))
    $startFragment = $startHtml + $utf8.GetByteCount($prefix)
    $endFragment = $startFragment + $utf8.GetByteCount($Fragment)
    $endHtml = $endFragment + $utf8.GetByteCount($suffix)
    $document = ($header -f $startHtml, $endHtml, $startFragment, $endFragment) + $prefix + $Fragment + $suffix
    # A trailing NUL, outside EndHTML, for readers that expect a C string
    return ,([byte[]]($utf8.GetBytes($document) + [byte]0))
}

function Set-ClipboardText {
    # Plain text, plus HTML and RTF copies when given, set together so each app
    # pastes the richest one it understands. Any of the three may be left out.
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Text, [string]$Html, [string]$Rtf)

    if (-not $PSCmdlet.ShouldProcess("Clipboard", "Set text content")) { return }
    if (-not $Text -and -not $Html -and -not $Rtf) {
        # Clipboard.SetText throws for an empty string
        Write-Host "Nothing to copy (empty text); clipboard left unchanged" -ForegroundColor Yellow
        return
    }
    if (-not $Html -and -not $Rtf) {
        [System.Windows.Forms.Clipboard]::SetText($Text)
        return
    }
    $data = New-Object System.Windows.Forms.DataObject
    if ($Text) {
        $data.SetData([System.Windows.Forms.DataFormats]::UnicodeText, $Text)
    }
    if ($Html) {
        # As raw bytes: .NET Framework would write a string in a code page, not UTF-8
        $bytes = New-ClipboardHtml -Fragment $Html
        $data.SetData([System.Windows.Forms.DataFormats]::Html, (New-Object System.IO.MemoryStream(,$bytes)))
    }
    if ($Rtf) {
        $data.SetData([System.Windows.Forms.DataFormats]::Rtf, $Rtf)
    }
    [System.Windows.Forms.Clipboard]::SetDataObject($data, $true)
}

function Get-LocalIPAddress {
    $ips = @()
    $networkAdapters = Get-NetAdapter | Where-Object {$_.Status -eq 'Up'}

    foreach ($adapter in $networkAdapters) {
        $ipConfig = Get-NetIPAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
        foreach ($ip in $ipConfig) {
            if ($ip.IPAddress -ne '127.0.0.1') {
                $ips += $ip.IPAddress
            }
        }
    }

    return $ips
}

function Send-ClientResponse {
    # One response line, encrypted under the session key (plain JSON without one: -NoEncrypt)
    param([System.Net.Sockets.NetworkStream]$Stream, [string]$Json, [byte[]]$KeyBytes)

    $line = if ($KeyBytes) { Encrypt-DHData -Data $Json -KeyBytes $KeyBytes } else { $Json }
    if (-not $line) { throw "Could not encrypt the response" }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($line + "`n")
    $Stream.Write($bytes, 0, $bytes.Length)
    $Stream.Flush()
}

function Invoke-ClientMessage {
    # Runs one message from an authenticated client (or any client under -NoEncrypt)
    param($MessageData, [string]$ReceivedText, [System.Net.Sockets.NetworkStream]$Stream, [byte[]]$SessionKey, [string]$RemoteEndpoint)

    $messageType = $MessageData.type
    Write-Host "Processing message type: $messageType" -ForegroundColor Cyan

    switch ($messageType) {
        "restart" {
            Write-Host "Restart request received" -ForegroundColor Yellow
            exit 42  # Special exit code to signal restart
        }
        "get_text" {
            Write-Host "Text input request received" -ForegroundColor Yellow
            $prompt = if ($MessageData.prompt) { [string]$MessageData.prompt } else { "Enter text:" }
            $result = Show-TextInputDialog -Prompt $prompt -RemoteEndpoint $RemoteEndpoint

            if ($result.success) {
                $response = @{ type = "text_response"; status = "success"; text = $result.text }
            } elseif ($result.cancelled) {
                $response = @{ type = "text_response"; status = "cancelled" }
            } else {
                $response = @{ type = "text_response"; status = "error"; message = $(if ($result.error) { $result.error } else { "Unknown error" }) }
            }
            Send-ClientResponse -Stream $Stream -Json ($response | ConvertTo-Json -Compress) -KeyBytes $SessionKey
            Write-Host "Sent text response to client" -ForegroundColor Green
        }
        "get_file" {
            Write-Host "File request received" -ForegroundColor Yellow
            $result = Show-FilePickerDialog -RemoteEndpoint $RemoteEndpoint

            if ($result.success) {
                Write-Host "Sending file: $($result.filename) ($([Math]::Round($result.content.Length / 1024, 2)) KB base64)" -ForegroundColor Green
                # Built by hand: the base64 needs no escaping, and ConvertTo-Json on a string
                # of up to ~133 MB is slow and may hit serializer limits on 5.1
                $json = '{"type":"file_response","status":"success","filename":' +
                    (ConvertTo-Json -InputObject ([string]$result.filename) -Compress) +
                    ',"content":"' + $result.content + '"}'
            } elseif ($result.cancelled) {
                $json = @{ type = "file_response"; status = "cancelled" } | ConvertTo-Json -Compress
            } else {
                $json = @{ type = "file_response"; status = "error"; message = $(if ($result.error) { $result.error } else { "Unknown error" }) } | ConvertTo-Json -Compress
            }
            Send-ClientResponse -Stream $Stream -Json $json -KeyBytes $SessionKey
            Write-Host "Sent file response to client" -ForegroundColor Green
        }
        "explorer" {
            $windowsPath = Get-ClientWindowsPath -MessageData $MessageData -RemoteEndpoint $RemoteEndpoint -Directory
            if ($windowsPath -and (Show-FileExplorerDialog -Path $windowsPath -RemoteEndpoint $RemoteEndpoint)) {
                Open-FileExplorer -WindowsPath $windowsPath | Out-Null
            }
        }
        "open_file" {
            $windowsPath = Get-ClientWindowsPath -MessageData $MessageData -RemoteEndpoint $RemoteEndpoint
            if ($windowsPath -and (Show-FileOpenDialog -Path $windowsPath -RemoteEndpoint $RemoteEndpoint)) {
                Open-File -WindowsPath $windowsPath | Out-Null
            }
        }
        "open_url" {
            $url = [string]$MessageData.url
            if (Show-UrlOpenDialog -Url $url -RemoteEndpoint $RemoteEndpoint) {
                Open-Url -Url $url | Out-Null
            }
        }
        "vscode" {
            $windowsPath = Get-ClientWindowsPath -MessageData $MessageData -RemoteEndpoint $RemoteEndpoint
            if ($windowsPath -and -not (Test-VSCodeSafePath -Path $windowsPath)) {
                $refusal = "Refused to open in VS Code: the path contains a character that is unsafe to pass to code.cmd (`" % ^ & | < > or a control character): $windowsPath"
                Write-Host $refusal -ForegroundColor Red
                Show-TrayBalloon -Title "NetPaste: VS Code request refused" -Text $refusal -Icon Warning
            }
            elseif ($windowsPath -and (Show-VSCodeDialog -Path $windowsPath -RemoteEndpoint $RemoteEndpoint)) {
                Open-InVSCode -Path $windowsPath | Out-Null
            }
        }
        "notification" {
            $notificationMessage = [string]$MessageData.message
            if (-not $notificationMessage) { $notificationMessage = "No message content" }
            Write-Host "Notification received ($($notificationMessage.Length) characters)" -ForegroundColor Yellow
            Show-Notification -Message $notificationMessage -RemoteEndpoint $RemoteEndpoint | Out-Null
        }
        "paste" {
            # "text" may be empty; only a message without it falls back to the raw message
            $textToClipboard = if ($null -ne $MessageData.text) { [string]$MessageData.text } else { $ReceivedText }
            # Formatted text comes with HTML and RTF copies (client --format)
            $pasteHtml = if ($MessageData.html -is [string]) { $MessageData.html } else { $null }
            $pasteRtf = if ($MessageData.rtf -is [string]) { $MessageData.rtf } else { $null }
            $warning = $null
            if ($pasteRtf) {
                $why = Test-RtfSafe -Rtf $pasteRtf
                if ($why) {
                    # Word would act on embedded objects and fields in the RTF; offer the plain text only
                    $warning = "The formatted copy was refused because $why. Only the plain text below can be copied."
                    Write-Host "Refused RTF from $($RemoteEndpoint): $why" -ForegroundColor Red
                    $pasteRtf = $null
                    $pasteHtml = $null
                }
            }
            Write-Host "Paste request: $($textToClipboard.Length) characters$(if ($pasteRtf) { ' with formatted copies' })" -ForegroundColor Cyan
            if (Show-PasteDialog -Data $textToClipboard -RemoteEndpoint $RemoteEndpoint -Html $pasteHtml -Rtf $pasteRtf -Warning $warning) {
                # The copies the user left ticked
                $formats = $script:pasteFormats
                # (edited copies when the user changed the formatted text)
                Set-ClipboardText `
                    -Text $(if ($formats -contains 'text') { $script:editedText } else { $null }) `
                    -Html $(if ($formats -contains 'html') { $script:editedHtml } else { $null }) `
                    -Rtf $(if ($formats -contains 'rtf') { $script:editedRtf } else { $null })
            }
        }
        default {
            # Unknown type - treat as paste of the raw message, as before
            if (Show-PasteDialog -Data $ReceivedText -RemoteEndpoint $RemoteEndpoint) {
                Set-ClipboardText -Text $script:editedText
            }
        }
    }
}

function Open-AuthenticatedMessage {
    # Decrypts the one message of an authenticated connection. Returns @{ Text; Data },
    # or $null (after logging why) when it is empty, unencrypted, broken or not a message.
    param([string]$Payload, [byte[]]$SessionKey)

    $Payload = $Payload.Trim()
    if (-not $Payload) {
        Write-Host "No data received after DH handshake" -ForegroundColor Yellow
        return $null
    }
    if (-not (Test-EncryptedMessage -Data $Payload)) {
        Write-Host "Rejected unencrypted data after authentication" -ForegroundColor Red
        return $null
    }
    $text = Decrypt-DHData -EncryptedData $Payload -KeyBytes $SessionKey
    if (-not $text) {
        Write-Host "Failed to decrypt data from authenticated client" -ForegroundColor Red
        # An authenticated client sent something broken: worth surfacing
        if (-not $script:consoleVisible) { Show-ConsoleWindow }
        return $null
    }
    Write-Host "Decrypted message: $($text.Length) characters" -ForegroundColor Green
    $data = Get-MessageData -Data $text
    if (-not $data) {
        Write-Host "Rejected message: not a single JSON object with a string type" -ForegroundColor Red
        return $null
    }
    return @{ Text = $text; Data = $data }
}

function Invoke-Connection {
    # Handles one connection: handshake and authentication (or pairing) under a deadline
    # and size cap, then one message. The caller closes the client.
    param([System.Net.Sockets.TcpClient]$Client)

    $remoteEndpoint = $Client.Client.RemoteEndPoint.ToString()

    # Connection balloon, at most one per 30 seconds so a flood of connections cannot spam it
    if ($script:notifyIcon -and ((Get-Date) - $script:lastConnectionBalloon).TotalSeconds -ge 30) {
        $script:lastConnectionBalloon = Get-Date
        Show-TrayBalloon -Title "NetPaste" -Text "Connection from $remoteEndpoint"
    }

    $stream = $Client.GetStream()
    $reader = New-ConnectionReader -Stream $stream
    $preAuthDeadline = (Get-Date).AddSeconds($script:PreAuthSeconds)

    Write-Host "[$(Get-Date -Format 'HH:mm:ss.fff')] Reading data from client $remoteEndpoint..." -ForegroundColor Cyan

    # The first line: a handshake, or (-NoEncrypt only) a plain message
    $first = Read-FramedMessage -Reader $reader -MaxBytes $script:MaxPreAuthBytes -Deadline $preAuthDeadline `
        -IdleMs $(if ($NoEncrypt) { 2000 } else { 0 })
    $firstText = $first.Text
    if (-not $firstText.Trim()) {
        Write-Host "No data received from $remoteEndpoint" -ForegroundColor Gray
        return
    }
    Write-Host "Received $($firstText.Length) characters (ended by $($first.End))" -ForegroundColor Gray

    $sessionKey = $null
    if (Test-DHHandshakeMessage -Data $firstText) {
        $session = Handle-DHHandshake -Stream $stream -HandshakeData $firstText
        if (-not $session) {
            # Before authentication anyone can cause this, so the console stays where it is
            Write-Host "DH handshake failed" -ForegroundColor Red
            return
        }

        # Authenticate with the paired secret (or handle a pairing request)
        $authLine = (Read-FramedMessage -Reader $reader -MaxBytes $script:MaxPreAuthBytes -Deadline $preAuthDeadline).Text
        $sessionKey = Handle-Authentication -Stream $stream -Session $session -RemoteEndpoint $remoteEndpoint -Line $authLine
        if (-not $sessionKey) {
            Write-Host "No authenticated session - closing connection" -ForegroundColor Yellow
            return
        }

        # One message: ends at a newline (clients waiting for a reply) or when the client closes
        $read = Read-FramedMessage -Reader $reader -MaxBytes $script:MaxMessageBytes `
            -Deadline (Get-Date).AddSeconds($script:MessageSeconds)
        $message = Open-AuthenticatedMessage -Payload $read.Text -SessionKey $sessionKey
        if (-not $message) { return }
        $receivedText = $message.Text
        $messageData = $message.Data
    }
    # Without a handshake there is no authentication: only allowed with -NoEncrypt
    elseif (-not $NoEncrypt -or (Test-EncryptedMessage -Data $firstText)) {
        Write-Host "Rejected message from $remoteEndpoint without DH handshake and authentication" -ForegroundColor Red
        return
    }
    else {
        Write-Host "Processing unauthenticated message (-NoEncrypt)" -ForegroundColor Yellow
        $receivedText = $firstText
        $messageData = $null
        if ($first.End -eq 'newline') {
            $messageData = Get-MessageData -Data $firstText
            if (-not $messageData) {
                # Legacy plain text: the whole connection is the message, newlines included
                $rest = $null
                try {
                    $rest = Read-FramedMessage -Reader $reader -MaxBytes $script:MaxMessageBytes `
                        -Deadline (Get-Date).AddSeconds($script:MessageSeconds) -UntilClose -IdleMs 2000
                }
                catch { $rest = $null }
                if ($rest -and $rest.Text) { $receivedText = $firstText + "`n" + $rest.Text }
            }
        }
        if (-not $messageData) { $messageData = Get-MessageData -Data $receivedText }
        if (-not $messageData) { $messageData = [pscustomobject]@{ type = 'paste'; text = $receivedText } }
    }

    Invoke-ClientMessage -MessageData $messageData -ReceivedText $receivedText -Stream $stream `
        -SessionKey $sessionKey -RemoteEndpoint $remoteEndpoint
}

# --- Connections without blocking (encrypted mode) ---
# The server has one thread, which also runs the tray and the dialogs. So that a client
# that connects and then sends nothing (or sends slowly) cannot hold everyone else for
# the whole pre-auth deadline, connections are polled: each loop pass reads only the
# bytes that have already arrived, and a connection moves on (handshake, then auth,
# then its one message) only when a whole line is in. Only running a message's dialog
# and action blocks, and that needs an authenticated client.
$script:MaxOpenConnections = 8
$script:connections = New-Object System.Collections.ArrayList

function Add-PolledConnection {
    param([System.Net.Sockets.TcpClient]$Client)

    # A flood of connections pushes out the oldest; a real client finishes within milliseconds
    while ($script:connections.Count -ge $script:MaxOpenConnections) {
        $oldest = $script:connections[0]
        Write-Host "Too many open connections - dropping $($oldest.Remote)" -ForegroundColor Yellow
        Close-PolledConnection -Connection $oldest
    }

    $remote = $Client.Client.RemoteEndPoint.ToString()
    if ($script:notifyIcon -and ((Get-Date) - $script:lastConnectionBalloon).TotalSeconds -ge 30) {
        $script:lastConnectionBalloon = Get-Date
        Show-TrayBalloon -Title "NetPaste" -Text "Connection from $remote"
    }
    Write-Host "[$(Get-Date -Format 'HH:mm:ss.fff')] Connection from $remote" -ForegroundColor Cyan

    $stream = $Client.GetStream()
    [void]$script:connections.Add(@{
        Client = $Client
        Stream = $stream
        Reader = (New-ConnectionReader -Stream $stream)
        Remote = $remote
        Phase = 'handshake'
        Deadline = (Get-Date).AddSeconds($script:PreAuthSeconds)
        MaxBytes = $script:MaxPreAuthBytes
        Scanned = 0
        Session = $null
        SessionKey = $null
    })
}

function Close-PolledConnection {
    param([hashtable]$Connection)
    $script:connections.Remove($Connection)
    try { $Connection.Client.Close() } catch { }
}

function Receive-Available {
    # Moves the bytes that have already arrived into the reader without waiting.
    # Returns 'line' when a whole line is buffered, 'close' when the client has closed
    # its end, otherwise 'wait'. Throws when the buffered data passes the size cap.
    param([hashtable]$Connection)

    $reader = $Connection.Reader
    $socket = $Connection.Client.Client
    $buffer = New-Object byte[] 65536
    $closed = $false
    while ($true) {
        $available = $socket.Available
        if ($available -le 0) {
            # Readable with nothing to read means the client closed (or reset) its end
            if ($socket.Poll(0, [System.Net.Sockets.SelectMode]::SelectRead) -and $socket.Available -eq 0) { $closed = $true }
            break
        }
        $count = $Connection.Stream.Read($buffer, 0, [Math]::Min($buffer.Length, $available))
        if ($count -le 0) { $closed = $true; break }
        $reader.Pending.Write($buffer, 0, $count)
        if ($reader.Pending.Length -gt $Connection.MaxBytes) {
            throw "Message from the client is larger than $([Math]::Round($Connection.MaxBytes / 1MB)) MB"
        }
    }

    # Look for a newline only in the bytes not searched on an earlier pass
    $length = [int]$reader.Pending.Length
    if ($length -gt $Connection.Scanned) {
        $newline = [Array]::IndexOf($reader.Pending.GetBuffer(), [byte]10, $Connection.Scanned, $length - $Connection.Scanned)
        $Connection.Scanned = $length
        if ($newline -ge 0) { return 'line' }
    }
    if ($closed) { return 'close' }
    return 'wait'
}

function Step-PolledConnection {
    # Advances one connection as far as the data it has sent allows.
    # Returns $true when the connection is finished and should be closed.
    param([hashtable]$Connection)

    if ((Get-Date) -gt $Connection.Deadline) {
        Write-Host "Timed out waiting for $($Connection.Remote) ($($Connection.Phase))" -ForegroundColor Gray
        return $true
    }
    $state = Receive-Available -Connection $Connection
    if ($state -eq 'wait') { return $false }
    if ($state -eq 'close' -and $Connection.Phase -ne 'message') {
        Write-Host "$($Connection.Remote) closed the connection during $($Connection.Phase)" -ForegroundColor Gray
        return $true
    }

    # The data is already buffered, so this returns at once
    $line = (Read-FramedMessage -Reader $Connection.Reader -MaxBytes $Connection.MaxBytes -Deadline $Connection.Deadline).Text
    # What is left in the reader is new to the newline search
    $Connection.Scanned = 0

    switch ($Connection.Phase) {
        'handshake' {
            if (-not (Test-DHHandshakeMessage -Data $line)) {
                Write-Host "Rejected message from $($Connection.Remote) without DH handshake and authentication" -ForegroundColor Red
                return $true
            }
            $Connection.Session = Handle-DHHandshake -Stream $Connection.Stream -HandshakeData $line
            if (-not $Connection.Session) {
                # Before authentication anyone can cause this, so the console stays where it is
                Write-Host "DH handshake failed" -ForegroundColor Red
                return $true
            }
            $Connection.Phase = 'auth'
        }
        'auth' {
            # A pairing request shows its dialog here, which blocks, as approvals do
            $key = Handle-Authentication -Stream $Connection.Stream -Session $Connection.Session `
                -RemoteEndpoint $Connection.Remote -Line $line
            if (-not $key) {
                Write-Host "No authenticated session - closing connection" -ForegroundColor Yellow
                return $true
            }
            $Connection.SessionKey = $key
            $Connection.Phase = 'message'
            $Connection.Deadline = (Get-Date).AddSeconds($script:MessageSeconds)
            $Connection.MaxBytes = $script:MaxMessageBytes
        }
        'message' {
            $message = Open-AuthenticatedMessage -Payload $line -SessionKey $Connection.SessionKey
            if ($message) {
                # Out of the poll list first: dialogs block, and a restart exits from in here
                $script:connections.Remove($Connection)
                try {
                    Invoke-ClientMessage -MessageData $message.Data -ReceivedText $message.Text -Stream $Connection.Stream `
                        -SessionKey $Connection.SessionKey -RemoteEndpoint $Connection.Remote
                }
                finally { try { $Connection.Client.Close() } catch { } }
            }
            return $true
        }
    }

    # The client may already have sent the next line (it was buffered with this one)
    return (Step-PolledConnection -Connection $Connection)
}

function Update-PolledConnections {
    # One pass over the open connections. Returns $true when any are still open.
    foreach ($connection in @($script:connections)) {
        if (-not $script:connections.Contains($connection)) { continue }
        $done = $true
        try { $done = Step-PolledConnection -Connection $connection }
        catch { Write-Host "Connection error from $($connection.Remote): $($_.Exception.Message)" -ForegroundColor Red }
        if ($done) { Close-PolledConnection -Connection $connection }
    }
    return ($script:connections.Count -gt 0)
}

# Check if this is the parent process (no -Child flag)
if (-not $Child) {
    # Parent process - continuously restart child processes

    # Handle Ctrl+C gracefully for parent using script scope
    $script:parentShouldStop = $false

    # Path of the PowerShell executable running this script, so restarts keep the same version
    $script:PowerShellExe = (Get-Process -Id $PID).Path
    if (-not $script:PowerShellExe) { $script:PowerShellExe = "powershell.exe" }
    Register-EngineEvent -SourceIdentifier PowerShell.Exiting -Action {
        $script:parentShouldStop = $true
    } | Out-Null

    do {

        # Start child process with -Child flag, NoTray parameter, and NoEncrypt parameter, using the
        # same PowerShell host as the parent (powershell.exe 5.1 or pwsh.exe 7+)
        $noTrayParam = if ($NoTray) { " -NoTray" } else { "" }
        $noEncryptParam = if ($NoEncrypt) { " -NoEncrypt" } else { "" }
        $childProcess = Start-Process -FilePath $script:PowerShellExe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Port $Port -Child$noTrayParam$noEncryptParam" -NoNewWindow -PassThru -Wait

        if ($childProcess.ExitCode -eq 42) {
            Start-Sleep -Seconds 1
        } else {
            break
        }

    } while (-not $script:parentShouldStop)

    exit 0
}

# Child process - main NetPaste functionality

# Initialize flags
$script:consoleVisible = $NoTray
$script:shouldRestart = $false

# Initialize system tray by default (unless NoTray specified)
if (-not $NoTray) {
    Initialize-SystemTray
    
    Write-Host @"

======================================
NetPaste is running in system tray mode
======================================
- Closing this window (X button or Alt+F4) STOPS NetPaste
- To hide it instead, double-click the system tray icon
- Right-click the system tray icon for menu options
- Use 'Exit NetPaste' in the tray menu to fully exit
======================================

"@ -ForegroundColor Cyan
    
    # Hide console window by default when using tray
    Start-Sleep -Milliseconds 1500  # Give time for user to see the message
    Hide-ConsoleWindow
}

# Main execution for child process
try {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Any, $Port)
    $listener.Start()

    $localIPs = Get-LocalIPAddress

    $readyTime = Get-Date
    $startupDuration = ($readyTime - $script:StartTime).TotalSeconds
    Write-Host "[$(Get-Date -Format 'HH:mm:ss.fff')] NetPaste ready - listening on port $Port (startup took $($startupDuration.ToString('F2')) seconds)" -ForegroundColor Green

    # Handle Ctrl+C gracefully using script scope
    $script:shouldStop = $false

    # Register event handler for Ctrl+C
    Register-EngineEvent -SourceIdentifier PowerShell.Exiting -Action {
        $script:shouldStop = $true
    } | Out-Null

    while (-not $script:shouldStop) {
        try {
            # Process Windows messages for tray icon if enabled
            if ($script:notifyIcon) {
                [System.Windows.Forms.Application]::DoEvents()
                
                # Check if console window exists but should be hidden
                # This handles the case where user tries to close the console
                if ($script:consoleVisible) {
                    $consoleWindow = [Win32Console]::GetConsoleWindow()
                    if ($consoleWindow -ne [IntPtr]::Zero) {
                        # Window still exists, keep processing
                    } else {
                        # Window was closed, but we're still running in tray
                        $script:consoleVisible = $false
                    }
                }
            }
            
            # Check for restart flag
            if ($script:shouldRestart) {
                Write-Host "Restart flag detected in main loop - exiting..." -ForegroundColor Yellow
                break
            }
            
            if ($NoEncrypt) {
                # Legacy plain-text mode: one connection at a time, read with blocking calls
                if ($listener.Pending()) {
                    $client = $listener.AcceptTcpClient()
                    try {
                        Invoke-Connection -Client $client
                    }
                    catch {
                        Write-Host "Connection error: $($_.Exception.Message)" -ForegroundColor Red
                    }
                    finally {
                        # Every path closes the connection, including errors and restart
                        $client.Close()
                    }
                } else {
                    Start-Sleep -Milliseconds 100
                }
            }
            else {
                # Take every waiting connection, then move each one on without blocking
                while ($listener.Pending()) { Add-PolledConnection -Client $listener.AcceptTcpClient() }
                $busy = Update-PolledConnections
                Start-Sleep -Milliseconds $(if ($busy) { 10 } else { 100 })
            }
        }
        catch [System.Net.Sockets.SocketException] {
            if ($_.Exception.SocketErrorCode -eq 'Interrupted') {
                break
            }
            # Continue the loop for socket errors (don't break)
            Start-Sleep -Milliseconds 500
        }
        catch {
            # Continue the loop for general errors (don't break)
            Start-Sleep -Milliseconds 500
        }
    }
}
catch {
    exit 1
}
finally {
    if ($listener) {
        $listener.Stop()
    }
    
    # Clean up system tray icon
    if ($script:notifyIcon) {
        $script:notifyIcon.Visible = $false
        $script:notifyIcon.Dispose()
    }

    # Clean up event registrations
    Get-EventSubscriber | Unregister-Event
    
    # Handle restart request
    if ($script:shouldRestart) {
        Write-Host "Restart requested - exiting with code 42" -ForegroundColor Yellow
        exit 42  # Special exit code to signal restart
    }
}

# End of child process execution