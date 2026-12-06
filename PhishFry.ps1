#requires -version 5.1
param([string]$Path)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$script:MaximumEmlBytes = 50MB
$script:Latin1Encoding = [System.Text.Encoding]::GetEncoding(28591)
$script:StrictUtf8 = [System.Text.UTF8Encoding]::new($false, $true)
function Get-Sha256Hex {
    param([byte[]]$Bytes); $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try { [System.BitConverter]::ToString($sha256.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant() } finally { $sha256.Dispose() }
}
function ConvertFrom-RawHeaderText {
    param([string]$Value)
    if ($Value -notmatch '[\x80-\xFF]') { return $Value }
    try { $script:StrictUtf8.GetString($script:Latin1Encoding.GetBytes($Value)) } catch { $Value }
}
function Read-EmlEntity {
    param([string]$Text)
    $separator = [regex]::Match($Text, "\r?\n\r?\n|\r\r")
    $headerText = if ($separator.Success) { $Text.Substring(0, $separator.Index) } else { $Text }
    $bodyText = if ($separator.Success) { $Text.Substring($separator.Index + $separator.Length) } else { '' }
    $unfolded = [regex]::Replace($headerText, "(?:\r\n?|\n)[ \t]+", ' ')
    $headers = @(foreach ($line in [regex]::Split($unfolded, "\r\n?|\n")) {
        if ($line -match '^([!-9;-~]+):\s*(.*)$') { [pscustomobject]@{ Name = $Matches[1]; Value = ConvertFrom-RawHeaderText -Value $Matches[2] } }
    })
    [pscustomobject]@{ Headers = $headers; BodyText = $bodyText }
}
function Get-EmlHeader {
    param([object[]]$Headers, [string]$Name, [switch]$All)
    foreach ($header in $Headers) {
        if (-not [string]::Equals($header.Name, $Name, [StringComparison]::OrdinalIgnoreCase)) { continue }
        if ($All) { $header.Value } else { return [string]$header.Value }
    }
}

function ConvertFrom-QuotedPrintableBytes {
    param([string]$Text)
    $textWithoutSoftBreaks = $Text -replace "=[ \t]*(?:\r\n|\n|\r)", ''
    $decoder = [System.Text.RegularExpressions.MatchEvaluator]{
        param($match)
        [string][char][Convert]::ToByte($match.Groups[1].Value, 16)
    }
    return $script:Latin1Encoding.GetBytes([regex]::Replace($textWithoutSoftBreaks, '=([0-9A-Fa-f]{2})', $decoder))
}
function ConvertFrom-Rfc2047Header {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return $Value }
    $decodeWord = [System.Text.RegularExpressions.MatchEvaluator]{
        param($match)
        try {
            $encoding = [System.Text.Encoding]::GetEncoding($match.Groups[1].Value); $payload = $match.Groups[3].Value
            [byte[]]$decodedBytes = if ($match.Groups[2].Value -ieq 'B') { [Convert]::FromBase64String($payload) } else { ConvertFrom-QuotedPrintableBytes -Text $payload.Replace('_', ' ') }
            return $encoding.GetString($decodedBytes)
        } catch { return $match.Value }
    }
    return [regex]::Replace([regex]::Replace($Value, '(?<=\?=)\s+(?==\?)', ''), '=\?([^?]+)\?([bBqQ])\?([^?]*)\?=', $decodeWord)
}
function Convert-TransferContent {
    param([string]$BodyText, [string]$TransferEncoding)
    $encodingName = if ($TransferEncoding) { $TransferEncoding.Trim().ToLowerInvariant() } else { '7bit' }
    if ($encodingName -notin @('base64', 'quoted-printable', '7bit', '8bit', 'binary')) {
        return [pscustomobject]@{ Success = $false; Bytes = [byte[]]@(); Status = 'Unsupported transfer encoding' }
    }
    try { switch ($encodingName) {
        'base64' { [byte[]]$bytes = [Convert]::FromBase64String(($BodyText -replace '\s', '')) }
        'quoted-printable' { [byte[]]$bytes = ConvertFrom-QuotedPrintableBytes -Text $BodyText }
        default { [byte[]]$bytes = $script:Latin1Encoding.GetBytes($BodyText) }
    }; [pscustomobject]@{ Success = $true; Bytes = $bytes; Status = $null } } catch { [pscustomobject]@{ Success = $false; Bytes = [byte[]]@(); Status = 'Decode failed' } }
}
function Split-MultipartBody {
    param([string]$BodyText, [string]$Boundary, [System.Collections.ArrayList]$Notes)
    $pattern = '(?m)^--' + [regex]::Escape($Boundary) + '(?<close>--)?[ \t]*(?:\r?\n|$)'
    $markers = [regex]::Matches($BodyText, $pattern, 'None', [TimeSpan]::FromSeconds(2))
    if ($markers.Count -gt 10001) { throw 'MIME depth or part count exceeds the analysis limit.' }
    if (-not $markers.Count) { [void]$Notes.Add("Multipart body has no '$Boundary' boundary markers; it was skipped."); return }
    for ($index = 0; $index -lt $markers.Count; $index++) {
        if ($markers[$index].Groups['close'].Success) { return }
        $start = $markers[$index].Index + $markers[$index].Length
        $end = if ($index + 1 -lt $markers.Count) { $markers[$index + 1].Index } else { $BodyText.Length }
        if ($index + 1 -eq $markers.Count) { [void]$Notes.Add("Missing closing MIME boundary '$Boundary'; the last part runs to the end of its parent.") }
        [regex]::Replace($BodyText.Substring($start, $end - $start), '\r?\n\z', '')
    }
}

function Read-MimeEntity {
    param([object]$Entity, [System.Collections.ArrayList]$TextParts, [System.Collections.ArrayList]$Attachments,
        [System.Collections.ArrayList]$Embedded, [System.Collections.ArrayList]$Notes, [int]$Depth = 0, [ref]$Remaining = ([ref]10000))
    $Remaining.Value -= 1
    if ($Depth -gt 30 -or $Remaining.Value -lt 0) { throw 'MIME depth or part count exceeds the analysis limit.' }
    $headers = @($Entity.Headers); $contentTypeValue = Get-EmlHeader -Headers $headers -Name 'Content-Type'
    try { $contentType = [System.Net.Mime.ContentType]::new($(if ($contentTypeValue) { $contentTypeValue } else { 'text/plain; charset=us-ascii' })) }
    catch {
        [void]$Notes.Add("Invalid Content-Type '$contentTypeValue'; the part was read as text/plain.")
        $contentType = [System.Net.Mime.ContentType]::new('text/plain; charset=us-ascii')
    }
    $mediaType = $contentType.MediaType.ToLowerInvariant()
    if ($mediaType.StartsWith('multipart/')) {
        if ([string]::IsNullOrWhiteSpace($contentType.Boundary)) { [void]$Notes.Add("A $mediaType part has no boundary; it was skipped."); return }
        foreach ($childPart in @(Split-MultipartBody -BodyText $Entity.BodyText -Boundary $contentType.Boundary -Notes $Notes)) {
            Read-MimeEntity -Entity (Read-EmlEntity -Text $childPart) -TextParts $TextParts -Attachments $Attachments -Embedded $Embedded -Notes $Notes -Depth ($Depth + 1) -Remaining $Remaining
        }
        return
    }
    $dispositionValue = Get-EmlHeader -Headers $headers -Name 'Content-Disposition'; $disposition = $null
    if ($dispositionValue) { try { $disposition = [System.Net.Mime.ContentDisposition]::new($dispositionValue) } catch { [void]$Notes.Add("Invalid Content-Disposition '$dispositionValue' was ignored.") } }
    $filename = if ($disposition) { $disposition.FileName } else { $null }
    if (-not $filename -and $disposition) { $filename = $disposition.Parameters['filename*'] }; if (-not $filename) { $filename = $contentType.Name }
    if (-not $filename) { $filename = $contentType.Parameters['name*'] }; if ($filename -match "^[^']*'[^']*'(.*)$") { $filename = $Matches[1] }
    if ($filename -and $filename -notmatch '%(?![0-9A-Fa-f]{2})') { $filename = [System.Uri]::UnescapeDataString($filename) }
    $isMessage = $mediaType -eq 'message/rfc822'
    $isAttachment = $isMessage -or ($disposition -and $disposition.DispositionType -ieq 'attachment') -or $filename
    if (-not $isAttachment -and $mediaType -notin @('text/plain', 'text/html')) { return }
    $decodedContent = Convert-TransferContent -BodyText $Entity.BodyText -TransferEncoding (Get-EmlHeader -Headers $headers -Name 'Content-Transfer-Encoding')
    if ($isAttachment) {
        $attachmentHash = if ($decodedContent.Success) { try { Get-Sha256Hex -Bytes ([byte[]]$decodedContent.Bytes) } catch { 'Hash failed' } } else { $decodedContent.Status }
        $displayName = if ($filename) { ConvertFrom-Rfc2047Header -Value $filename } elseif ($isMessage) { 'Embedded message' } else { 'Unnamed attachment' }
        [void]$Attachments.Add([pscustomobject]@{
            Filename = $displayName; ContentType = $mediaType; Hash = $attachmentHash
            Size = if ($decodedContent.Success) { '{0:N0} bytes' -f $decodedContent.Bytes.Length } else { $decodedContent.Status }
            CanCopyHash = $decodedContent.Success -and $attachmentHash -ne 'Hash failed'
        })
        if (-not $decodedContent.Success) { return }
        if ($isMessage) {
            $inner = Read-EmlEntity -Text $script:Latin1Encoding.GetString([byte[]]$decodedContent.Bytes)
            if (-not $inner.Headers.Count) { [void]$Notes.Add("Embedded message '$displayName' has no usable headers."); return }
            [void]$Embedded.Add((New-AnalysisResult -Headers $inner.Headers))
            Read-MimeEntity -Entity $inner -TextParts $TextParts -Attachments $Attachments -Embedded $Embedded -Notes $Notes -Depth ($Depth + 1) -Remaining $Remaining
            return
        }
        if ($mediaType -notin @('text/html', 'image/svg+xml') -and $displayName -notmatch '(?i)\.(?:s?html?|svg)$') { return }
    } elseif (-not $decodedContent.Success) {
        [void]$Notes.Add("A $mediaType part could not be transfer-decoded ($($decodedContent.Status)); it was skipped.")
        return
    }
    $charset = if ($contentType.CharSet) { $contentType.CharSet } else { 'utf-8' }
    try { $encoding = [System.Text.Encoding]::GetEncoding($charset) }
    catch { [void]$Notes.Add("Unknown charset '$charset' in a $mediaType part; it was read as UTF-8."); $encoding = [System.Text.Encoding]::UTF8 }
    [void]$TextParts.Add([pscustomobject]@{ MediaType = $(if ($mediaType -eq 'text/plain') { 'text/plain' } else { 'text/html' }); Text = $encoding.GetString([byte[]]$decodedContent.Bytes) })
}
function Get-ExtractedUrls {
    param([object[]]$TextParts)
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $urlPattern = '(?i)\bhttps?://[^\s<>"'']+'
    $attributePattern = '(?is)\b(?:href|src|action)\s*=\s*(?:"(?<url>[^"]*)"|''(?<url>[^'']*)''|(?<url>[^\s>]+))'
    foreach ($part in $TextParts) {
        $text = [string]$part.Text
        if ($part.MediaType -eq 'text/html') {
            foreach ($attribute in [regex]::Matches($text, $attributePattern, 'None', [TimeSpan]::FromSeconds(2))) {
                $url = [System.Net.WebUtility]::HtmlDecode($attribute.Groups['url'].Value).Trim()
                $parsed = $null
                if ([Uri]::TryCreate($url, 'Absolute', [ref]$parsed) -and $parsed.Scheme -in @('http', 'https') -and $seen.Add($url)) { $url }
            }
            $text = [System.Net.WebUtility]::HtmlDecode([regex]::Replace($text, $attributePattern, ' ', 'None', [TimeSpan]::FromSeconds(2)))
        }
        foreach ($match in [regex]::Matches($text, $urlPattern, 'None', [TimeSpan]::FromSeconds(2))) {
            $url = $match.Value.TrimEnd('.', ',', ';', ':', '!', '?')
            while ($url.EndsWith(')') -and $url.Split(')').Count -gt $url.Split('(').Count) { $url = $url.Substring(0, $url.Length - 1).TrimEnd('.', ',', ';', ':', '!', '?') }
            if ($seen.Add($url)) { $url }
        }
    }
}

function Get-DomainFromAddressHeader {
    param([string[]]$AddressHeader)
    if (@($AddressHeader).Count -gt 1) { return 'Decode failed' }
    $address = $AddressHeader -join ''
    if ([string]::IsNullOrWhiteSpace($address) -or $address -eq 'Not present' -or $address -eq '<>') { return 'Not present' }
    try { $mailboxes = [System.Net.Mail.MailAddressCollection]::new(); $mailboxes.Add($address); if ($mailboxes.Count -eq 1) { return $mailboxes[0].Host }; return 'Decode failed' }
    catch { return 'Decode failed' }
}

$script:AuthCommentPattern = '\((?>[^()\\]+|\\.|(?<Depth>\()|(?<-Depth>\)))*(?(Depth)(?!))\)|"(?:\\.|[^"\\])*"'
function Get-AuthservId {
    param([object[]]$Headers)
    $value = Get-EmlHeader -Headers $Headers -Name 'Authentication-Results'
    if (-not $value) { return $null }
    $clean = [regex]::Replace($value, $script:AuthCommentPattern, ' ', 'None', [TimeSpan]::FromSeconds(2))
    return (($clean -split ';', 2)[0].Trim() -split '\s+')[0].ToLowerInvariant()
}
function Get-NormalizedAuthenticationResult {
    param([object[]]$Headers, [ValidateSet('spf', 'dkim', 'dmarc')][string]$Method)
    $results = [System.Collections.Generic.HashSet[string]]::new()
    $authservId = Get-AuthservId -Headers $Headers
    $pattern = '(?i);\s*' + $Method + '(?:/\d+)?\s*=\s*(?<result>[^\s;]*)(?=\s|;|$)'
    $validResult = '(?i)^(?:pass|fail|none|temperror|permerror' + $(if ($Method -eq 'spf') { '|softfail|neutral' } elseif ($Method -eq 'dkim') { '|policy|neutral' }) + ')$'
    foreach ($value in @(Get-EmlHeader -Headers $Headers -Name 'Authentication-Results' -All)) {
        $clean = [regex]::Replace($value, $script:AuthCommentPattern, ' ', 'None', [TimeSpan]::FromSeconds(2))
        if ((($clean -split ';', 2)[0].Trim() -split '\s+')[0].ToLowerInvariant() -ne $authservId) { continue }
        if ($clean -match '["()\\]') { return 'Unrecognized' }
        foreach ($match in [regex]::Matches($clean, $pattern)) {
            if ($match.Groups['result'].Value -notmatch $validResult) { return 'Unrecognized' }
            [void]$results.Add($match.Groups['result'].Value.ToUpperInvariant())
        }
    }
    if (-not $results.Count -and $Method -eq 'spf') {
        $value = Get-EmlHeader -Headers $Headers -Name 'Received-SPF'
        if ($value -and $value -match '(?i)^\s*(?<result>[^\s;]*)(?=\s|;|$)') {
            if ($Matches['result'] -notmatch $validResult) { return 'Unrecognized' }
            [void]$results.Add($Matches['result'].ToUpperInvariant())
        }
    }
    if ($results.Count -gt 1) { return 'Conflicting' }
    if ($results.Count) { return @($results)[0] }
    return 'Not present'
}

function Get-FirstReceivedEvidence {
    param([object[]]$Headers)
    $evidence = [pscustomobject]@{ Host = 'Not present'; IP = 'Not present' }
    $receivedValues = @(Get-EmlHeader -Headers $Headers -Name 'Received' -All)
    if (-not $receivedValues.Count) { return $evidence }
    $fromMatch = [regex]::Match([string]$receivedValues[-1],
        '(?is)(?:^|\s)from\s+(?<segment>.+?)(?=\s+by\s+|\s+via\s+|\s+with\s+|\s*;|$)'
    )
    if (-not $fromMatch.Success) { return $evidence }
    $segment = $fromMatch.Groups['segment'].Value.Trim()
    $hostMatch = [regex]::Match($segment, '^(?<host>[^\s(;]+)')
    if ($hostMatch.Success) { $evidence.Host = $hostMatch.Groups['host'].Value }
    $ipMatch = [regex]::Match($segment,
        '(?i)\[(?:IPv6:)?(?<ip>[0-9A-F:.]+)\]|(?<![\d.])(?<ip>(?:\d{1,3}\.){3}\d{1,3})(?![\d.])'
    )
    if ($ipMatch.Success) { $parsedIp = $null; if ([System.Net.IPAddress]::TryParse($ipMatch.Groups['ip'].Value, [ref]$parsedIp)) { $evidence.IP = $parsedIp.ToString() } }
    return $evidence
}
function Get-DisplayHeaderValue {
    param([object[]]$Headers, [string]$Name)
    $value = Get-EmlHeader -Headers $Headers -Name $Name
    if ([string]::IsNullOrWhiteSpace($value)) { return 'Not present' }; ConvertFrom-Rfc2047Header -Value $value
}
function Test-EmlFile {
    param([string]$Path)
    try {
        if ([string]::IsNullOrWhiteSpace($Path)) { throw 'Choose an EML file first.' }
        if ($Path -match '^[\\/]{2}') { throw 'Copy the EML file to a local drive first.' }
        if ($env:OS -eq 'Windows_NT' -and ($Path -notmatch '^[A-Za-z]:\\[^:]*$' -or [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Path)).DriveType -eq 'Network')) { throw 'Select a local drive.' }
        for ($entry = [IO.FileInfo]::new($Path); $null -ne $entry; $entry = [IO.Directory]::GetParent($entry.FullName)) { if ($entry.Exists -and ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Select a file without linked directories.' } }
        if (-not [IO.File]::Exists($Path)) { throw 'The selected file no longer exists.' }
        if ([IO.Path]::GetExtension($Path) -ine '.eml') { throw 'Select a file with the .eml extension.' }
        $fileInfo = [IO.FileInfo]::new($Path); if ($fileInfo.Length -eq 0) { throw 'The selected EML file is empty.' }; if ($fileInfo.Length -gt $script:MaximumEmlBytes) { throw 'The selected EML file is larger than 50 MB.' }
    }
    catch { return [pscustomobject]@{ Valid = $false; Message = $_.Exception.Message } }
    return [pscustomobject]@{ Valid = $true; Message = $null }
}

function New-AnalysisResult {
    param([object[]]$Headers = @(), [string[]]$Urls = @(), [object[]]$Attachments = @(),
        [object[]]$Embedded = @(), [string[]]$Notes = @(), [string]$EmlSha256 = 'Not present')
    $overview = [ordered]@{}
    foreach ($name in 'Subject', 'Date', 'From', 'To', 'Cc') { $overview[$name] = Get-DisplayHeaderValue -Headers $Headers -Name $name }
    $overview['EML SHA-256'] = $EmlSha256
    $authservId = Get-AuthservId -Headers $Headers
    $authentication = [ordered]@{}
    foreach ($method in 'SPF', 'DKIM', 'DMARC') { $authentication[$method] = Get-NormalizedAuthenticationResult -Headers $Headers -Method $method }
    $firstSeen = Get-FirstReceivedEvidence -Headers $Headers; $fromDomain = Get-DomainFromAddressHeader -AddressHeader @(Get-EmlHeader -Headers $Headers -Name 'From' -All)
    $senderValue = @(Get-EmlHeader -Headers $Headers -Name 'Sender' -All); $senderDomain = if (-not $senderValue.Count) { $fromDomain } else { Get-DomainFromAddressHeader -AddressHeader $senderValue }
    return [pscustomobject]@{
        Overview = $overview; Authentication = $authentication
        Metadata = [ordered]@{
            'From Domain'     = $fromDomain
            'Sender Domain'   = $senderDomain
            'Envelope Sender' = Get-DisplayHeaderValue -Headers $Headers -Name 'Return-Path'
            'Envelope Domain' = Get-DomainFromAddressHeader -AddressHeader @(Get-EmlHeader -Headers $Headers -Name 'Return-Path' -All)
            'Reply-To'        = Get-DisplayHeaderValue -Headers $Headers -Name 'Reply-To'
            'First Seen IP'   = $firstSeen.IP
            'First Seen Host' = $firstSeen.Host
            'Auth Results ID' = if ($authservId) { $authservId } else { 'Not present' }
        }
        Urls = $Urls; Attachments = $Attachments; Embedded = $Embedded; Notes = $Notes
    }
}
function Invoke-PhishFryAnalysis {
    param([string]$Path)
    $validation = Test-EmlFile -Path $Path; if (-not $validation.Valid) { throw $validation.Message }
    try {
        $stream = [IO.File]::Open($Path, 'Open', 'Read', 'Read')
        try {
            if ($stream.Length -eq 0 -or $stream.Length -gt $script:MaximumEmlBytes) { throw 'Invalid EML size.' }; [byte[]]$fileBytes = [IO.BinaryReader]::new($stream).ReadBytes([int]$stream.Length); if ($fileBytes.Length -ne $stream.Length) { throw 'Incomplete EML read.' }
        } finally { $stream.Dispose() }
        $rootEntity = Read-EmlEntity -Text $script:Latin1Encoding.GetString($fileBytes)
    }
    catch { throw 'The selected EML file could not be read or parsed.' }
    if (-not $rootEntity.Headers.Count) { throw 'The EML file does not contain usable message headers.' }
    $textParts = [System.Collections.ArrayList]::new(); $attachments = [System.Collections.ArrayList]::new()
    $embedded = [System.Collections.ArrayList]::new(); $notes = [System.Collections.ArrayList]::new()
    Read-MimeEntity -Entity $rootEntity -TextParts $textParts -Attachments $attachments -Embedded $embedded -Notes $notes
    New-AnalysisResult -Headers $rootEntity.Headers -Urls @(Get-ExtractedUrls -TextParts @($textParts)) -Attachments @($attachments) `
        -Embedded @($embedded) -Notes @($notes | Select-Object -Unique) -EmlSha256 (Get-Sha256Hex -Bytes $fileBytes)
}
function ConvertTo-EmbeddedRows {
    param([object[]]$Embedded)
    $number = 0
    foreach ($message in $Embedded) {
        $number++
        $fields = [ordered]@{ Subject = $message.Overview['Subject']; From = $message.Overview['From'] }
        $fields['Authentication'] = @($message.Authentication.GetEnumerator() | ForEach-Object { "$($_.Key) $($_.Value)" }) -join ' / '
        foreach ($entry in $message.Metadata.GetEnumerator()) { $fields[$entry.Key] = $entry.Value }
        foreach ($entry in $fields.GetEnumerator()) {
            $value = [string]$entry.Value
            if ($value -eq 'Not present') { continue }
            [pscustomobject]@{ Label = "#$number $($entry.Key)"; Value = $value; CanCopy = $value -ne 'Decode failed' }
        }
    }
}
if ($PSBoundParameters.ContainsKey('Path')) {
    try { Invoke-PhishFryAnalysis -Path $Path | ConvertTo-Json -Depth 8; exit 0 }
    catch { [Console]::Error.WriteLine("PhishFry: $($_.Exception.Message)"); exit 2 }
}
Add-Type -AssemblyName PresentationFramework
$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml" xmlns:shell="clr-namespace:System.Windows.Shell;assembly=PresentationFramework" Title="PhishFry - EML Analyzer" Width="1280" Height="912" MinWidth="1000" MinHeight="680" WindowStartupLocation="CenterScreen" WindowStyle="None" ResizeMode="CanResize" Background="#F3F6F4" FontFamily="Segoe UI" Foreground="#172729">
<shell:WindowChrome.WindowChrome>
<shell:WindowChrome CaptionHeight="46" ResizeBorderThickness="6" CornerRadius="0" GlassFrameThickness="0" />
</shell:WindowChrome.WindowChrome>
<Window.Resources>
<BooleanToVisibilityConverter x:Key="BooleanToVisibility" />
<Style x:Key="ActionButton" TargetType="Button"><Setter Property="Height" Value="40" /><Setter Property="MinWidth" Value="110" /><Setter Property="Padding" Value="16,0" /><Setter Property="Background" Value="White" /><Setter Property="BorderBrush" Value="#AEBAB6" /><Setter Property="BorderThickness" Value="1" /><Setter Property="FontFamily" Value="Segoe UI Semibold" /><Setter Property="FontSize" Value="14" /><Setter Property="Cursor" Value="Hand" />
</Style>
<Style x:Key="PrimaryButton" TargetType="Button" BasedOn="{StaticResource ActionButton}"><Setter Property="Background" Value="#D96D00" /><Setter Property="Foreground" Value="White" /><Setter Property="BorderBrush" Value="#D96D00" />
</Style>
<Style x:Key="TitleBarButton" TargetType="Button"><Setter Property="Background" Value="Transparent" /><Setter Property="BorderThickness" Value="0" /><Setter Property="Cursor" Value="Hand" /><Setter Property="Focusable" Value="False" /><Setter Property="Template"><Setter.Value><ControlTemplate TargetType="Button"><Border Background="{TemplateBinding Background}"><ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center" /></Border></ControlTemplate></Setter.Value></Setter><Style.Triggers><Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#0D4448" /></Trigger><Trigger Property="IsPressed" Value="True"><Setter Property="Background" Value="#0A373B" /></Trigger></Style.Triggers>
</Style>
<Style x:Key="CloseTitleBarButton" TargetType="Button" BasedOn="{StaticResource TitleBarButton}"><Style.Triggers><Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#C42B1C" /></Trigger><Trigger Property="IsPressed" Value="True"><Setter Property="Background" Value="#A92318" /></Trigger></Style.Triggers>
</Style>
<Style x:Key="CopyButton" TargetType="Button"><Setter Property="ToolTip" Value="Copy value" /><Setter Property="Width" Value="32" /><Setter Property="Height" Value="28" /><Setter Property="Padding" Value="0" /><Setter Property="Margin" Value="4,0" /><Setter Property="Background" Value="Transparent" /><Setter Property="BorderThickness" Value="0" /><Setter Property="Cursor" Value="Hand" /><Setter Property="Template"><Setter.Value><ControlTemplate TargetType="Button"><Border x:Name="CopySurface" Background="Transparent" CornerRadius="3"><Grid Width="16" Height="16"><Rectangle Width="9" Height="10" HorizontalAlignment="Right" VerticalAlignment="Top" Stroke="#52615E" StrokeThickness="1.2" RadiusX="1" RadiusY="1" /><Rectangle Width="9" Height="10" HorizontalAlignment="Left" VerticalAlignment="Bottom" Fill="White" Stroke="#52615E" StrokeThickness="1.2" RadiusX="1" RadiusY="1" /></Grid></Border><ControlTemplate.Triggers><Trigger Property="IsMouseOver" Value="True"><Setter TargetName="CopySurface" Property="Background" Value="#E8EEEB" /></Trigger><Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0" /></Trigger></ControlTemplate.Triggers></ControlTemplate></Setter.Value></Setter>
</Style>
<Style x:Key="Section" TargetType="Border"><Setter Property="Background" Value="White" /><Setter Property="BorderBrush" Value="#D5DEDA" /><Setter Property="BorderThickness" Value="1" /><Setter Property="CornerRadius" Value="3" />
</Style>
<Style x:Key="SectionTitle" TargetType="TextBlock"><Setter Property="Foreground" Value="White" /><Setter Property="FontFamily" Value="Segoe UI Semibold" /><Setter Property="FontSize" Value="15" /><Setter Property="Margin" Value="12,0" /><Setter Property="VerticalAlignment" Value="Center" />
</Style>
<DataTemplate x:Key="ValueRowTemplate"><Border BorderBrush="#E2E8E5" BorderThickness="0,0,0,1" MinHeight="34"><Grid Margin="12,0,0,0"><Grid.ColumnDefinitions><ColumnDefinition Width="165" /><ColumnDefinition Width="*" /><ColumnDefinition Width="52" /></Grid.ColumnDefinitions><TextBlock Text="{Binding Label}" FontFamily="Segoe UI Semibold" FontSize="13" VerticalAlignment="Center" /><TextBlock Grid.Column="1" Text="{Binding Value}" FontFamily="Consolas" FontSize="12" VerticalAlignment="Center" TextWrapping="Wrap" Margin="0,7,4,7" ToolTip="{Binding Value}" /><Button Grid.Column="2" Style="{StaticResource CopyButton}" Tag="{Binding Value}" IsEnabled="{Binding CanCopy}" Visibility="{Binding CanCopy, Converter={StaticResource BooleanToVisibility}}" /></Grid></Border>
</DataTemplate>
<DataTemplate x:Key="UrlTemplate"><Border BorderBrush="#E2E8E5" BorderThickness="0,0,0,1" MinHeight="36"><Grid Margin="12,0,0,0"><Grid.ColumnDefinitions><ColumnDefinition Width="*" /><ColumnDefinition Width="52" /></Grid.ColumnDefinitions><TextBlock Text="{Binding}" FontFamily="Consolas" FontSize="12" VerticalAlignment="Center" TextTrimming="CharacterEllipsis" ToolTip="{Binding}" /><Button Grid.Column="1" Style="{StaticResource CopyButton}" Tag="{Binding}" /></Grid></Border>
</DataTemplate>
</Window.Resources>
<Grid>
<Grid.RowDefinitions><RowDefinition Height="46" /><RowDefinition Height="70" /><RowDefinition Height="*" />
</Grid.RowDefinitions>
<Border Grid.Row="0" Background="#062A2D"><Grid><Grid.ColumnDefinitions><ColumnDefinition Width="*" /><ColumnDefinition Width="48" /><ColumnDefinition Width="48" /><ColumnDefinition Width="48" /></Grid.ColumnDefinitions><StackPanel Grid.ColumnSpan="4" Orientation="Horizontal" HorizontalAlignment="Center" VerticalAlignment="Center" IsHitTestVisible="False"><TextBlock Text="PHISHFRY" Foreground="#D96D00" FontFamily="Segoe UI Semibold" FontSize="24" VerticalAlignment="Center" /><TextBlock Text="-" Foreground="White" FontFamily="Segoe UI" FontSize="17" Margin="10,0" VerticalAlignment="Center" /><TextBlock Text="EML Evidence Analyzer" Foreground="White" FontFamily="Segoe UI" FontSize="17" Margin="0,2,0,0" VerticalAlignment="Center" /></StackPanel><Button x:Name="MinimizeButton" Grid.Column="1" ToolTip="Minimize" Style="{StaticResource TitleBarButton}" shell:WindowChrome.IsHitTestVisibleInChrome="True"><Viewbox Width="12" Height="12"><Canvas Width="12" Height="12"><Path Data="M1,6 L11,6" Stroke="White" StrokeThickness="1" StrokeStartLineCap="Square" StrokeEndLineCap="Square" /></Canvas></Viewbox></Button><Button x:Name="MaximizeButton" Grid.Column="2" ToolTip="Maximize or restore" Style="{StaticResource TitleBarButton}" shell:WindowChrome.IsHitTestVisibleInChrome="True"><Grid><Viewbox x:Name="MaximizeGlyph" Width="12" Height="12"><Canvas Width="12" Height="12"><Rectangle Canvas.Left="1.5" Canvas.Top="1.5" Width="9" Height="9" Stroke="White" StrokeThickness="1" /></Canvas></Viewbox><Viewbox x:Name="RestoreGlyph" Width="12" Height="12" Visibility="Collapsed"><Canvas Width="12" Height="12"><Path Data="M4,3 L4,1.5 L10.5,1.5 L10.5,8 L9,8" Stroke="White" StrokeThickness="1" /><Rectangle Canvas.Left="1.5" Canvas.Top="3.5" Width="7" Height="7" Stroke="White" StrokeThickness="1" /></Canvas></Viewbox></Grid></Button><Button x:Name="CloseButton" Grid.Column="3" ToolTip="Close" Style="{StaticResource CloseTitleBarButton}" shell:WindowChrome.IsHitTestVisibleInChrome="True"><Viewbox Width="12" Height="12"><Canvas Width="12" Height="12"><Path Data="M2,2 L10,10 M10,2 L2,10" Stroke="White" StrokeThickness="1" StrokeStartLineCap="Square" StrokeEndLineCap="Square" /></Canvas></Viewbox></Button></Grid>
</Border>
<Grid Grid.Row="1" Margin="22,12,22,10"><Grid.ColumnDefinitions><ColumnDefinition Width="85" /><ColumnDefinition Width="*" /><ColumnDefinition Width="12" /><ColumnDefinition Width="125" /><ColumnDefinition Width="12" /><ColumnDefinition Width="125" /><ColumnDefinition Width="12" /><ColumnDefinition Width="110" /></Grid.ColumnDefinitions><TextBlock Text="Email file" FontFamily="Segoe UI Semibold" VerticalAlignment="Center" /><TextBox x:Name="FilePathBox" Grid.Column="1" Height="40" IsReadOnly="True" Padding="10,0" VerticalContentAlignment="Center" Background="White" BorderBrush="#D5DEDA" /><Button x:Name="ChooseButton" Grid.Column="3" Content="Choose EML" Style="{StaticResource ActionButton}" /><Button x:Name="AnalyzeButton" Grid.Column="5" Content="Analyze" Style="{StaticResource PrimaryButton}" IsEnabled="False" /><Button x:Name="ClearButton" Grid.Column="7" Content="Clear" Style="{StaticResource ActionButton}" />
</Grid>
<ScrollViewer Grid.Row="2" VerticalScrollBarVisibility="Auto"><Grid Margin="22,8,22,6"><Grid.RowDefinitions><RowDefinition Height="Auto" /><RowDefinition Height="12" /><RowDefinition Height="Auto" /><RowDefinition Height="12" /><RowDefinition Height="Auto" /><RowDefinition Height="Auto" /><RowDefinition Height="Auto" /></Grid.RowDefinitions><Grid Grid.Row="0"><Grid.ColumnDefinitions><ColumnDefinition Width="49*" /><ColumnDefinition Width="12" /><ColumnDefinition Width="51*" /></Grid.ColumnDefinitions>
<StackPanel Grid.Column="0">
<Border Style="{StaticResource Section}" Margin="0,0,0,12"><Grid><Grid.RowDefinitions><RowDefinition Height="36" /><RowDefinition Height="Auto" /></Grid.RowDefinitions><Border Background="#062A2D" CornerRadius="5,5,0,0"><TextBlock Text="Overview" Style="{StaticResource SectionTitle}" /></Border><ItemsControl x:Name="OverviewList" Grid.Row="1" ItemTemplate="{StaticResource ValueRowTemplate}" /></Grid></Border>
<Border Style="{StaticResource Section}" Margin="0,0,0,12"><Grid><Grid.RowDefinitions><RowDefinition Height="36" /><RowDefinition Height="58" /></Grid.RowDefinitions><Border Background="#062A2D" CornerRadius="5,5,0,0"><TextBlock Text="Reported Authentication" Style="{StaticResource SectionTitle}" /></Border><Grid Grid.Row="1" Margin="8"><Grid.ColumnDefinitions><ColumnDefinition Width="*" /><ColumnDefinition Width="8" /><ColumnDefinition Width="*" /><ColumnDefinition Width="8" /><ColumnDefinition Width="*" /></Grid.ColumnDefinitions><Border Grid.Column="0" BorderBrush="#D5DEDA" BorderThickness="1" CornerRadius="4"><StackPanel Orientation="Horizontal" HorizontalAlignment="Center" VerticalAlignment="Center"><TextBlock Text="SPF" FontFamily="Segoe UI Semibold" Margin="0,0,10,0" /><TextBlock x:Name="SpfStatus" Text="Not present" Foreground="#778481" /></StackPanel></Border><Border Grid.Column="2" BorderBrush="#D5DEDA" BorderThickness="1" CornerRadius="4"><StackPanel Orientation="Horizontal" HorizontalAlignment="Center" VerticalAlignment="Center"><TextBlock Text="DKIM" FontFamily="Segoe UI Semibold" Margin="0,0,10,0" /><TextBlock x:Name="DkimStatus" Text="Not present" Foreground="#778481" /></StackPanel></Border><Border Grid.Column="4" BorderBrush="#D5DEDA" BorderThickness="1" CornerRadius="4"><StackPanel Orientation="Horizontal" HorizontalAlignment="Center" VerticalAlignment="Center"><TextBlock Text="DMARC" FontFamily="Segoe UI Semibold" Margin="0,0,10,0" /><TextBlock x:Name="DmarcStatus" Text="Not present" Foreground="#778481" /></StackPanel></Border></Grid></Grid></Border></StackPanel>
<Border Grid.Column="2" Style="{StaticResource Section}"><Grid><Grid.RowDefinitions><RowDefinition Height="36" /><RowDefinition Height="Auto" /></Grid.RowDefinitions><Border Background="#062A2D" CornerRadius="5,5,0,0"><TextBlock Text="Sender Evidence" Style="{StaticResource SectionTitle}" /></Border><ItemsControl x:Name="MetadataList" Grid.Row="1" ItemTemplate="{StaticResource ValueRowTemplate}" /></Grid></Border></Grid>
<Border Grid.Row="2" Style="{StaticResource Section}"><Grid><Grid.RowDefinitions><RowDefinition Height="36" /><RowDefinition Height="Auto" /></Grid.RowDefinitions><Border Background="#062A2D" CornerRadius="5,5,0,0"><TextBlock Text="URLs" Style="{StaticResource SectionTitle}" /></Border><Grid Grid.Row="1"><ItemsControl x:Name="UrlList" ItemTemplate="{StaticResource UrlTemplate}" /><TextBlock x:Name="UrlEmpty" Text="Not present" Margin="12" Foreground="#778481" /></Grid></Grid></Border>
<Border Grid.Row="4" Style="{StaticResource Section}"><Grid><Grid.RowDefinitions><RowDefinition Height="36" /><RowDefinition Height="Auto" /></Grid.RowDefinitions><Border Background="#062A2D" CornerRadius="5,5,0,0"><TextBlock Text="Attachments" Style="{StaticResource SectionTitle}" /></Border><Grid Grid.Row="1"><Grid.RowDefinitions><RowDefinition Height="34" /><RowDefinition Height="Auto" /></Grid.RowDefinitions><Grid Background="#F7F9F8"><Grid.ColumnDefinitions><ColumnDefinition Width="240" /><ColumnDefinition Width="220" /><ColumnDefinition Width="130" /><ColumnDefinition Width="*" /></Grid.ColumnDefinitions><TextBlock Text="Filename" Margin="12,0" FontFamily="Segoe UI Semibold" VerticalAlignment="Center" /><TextBlock Grid.Column="1" Text="Content Type" Margin="12,0" FontFamily="Segoe UI Semibold" VerticalAlignment="Center" /><TextBlock Grid.Column="2" Text="Decoded Size" Margin="12,0" FontFamily="Segoe UI Semibold" VerticalAlignment="Center" /><TextBlock Grid.Column="3" Text="SHA-256" Margin="12,0" FontFamily="Segoe UI Semibold" VerticalAlignment="Center" /></Grid>
<ItemsControl x:Name="AttachmentGrid" Grid.Row="1"><ItemsControl.ItemTemplate><DataTemplate><Border BorderBrush="#E2E8E5" BorderThickness="0,1,0,0" MinHeight="34"><Grid><Grid.ColumnDefinitions><ColumnDefinition Width="240" /><ColumnDefinition Width="220" /><ColumnDefinition Width="130" /><ColumnDefinition Width="*" /></Grid.ColumnDefinitions><TextBlock Text="{Binding Filename}" Margin="12,0" VerticalAlignment="Center" TextTrimming="CharacterEllipsis" /><TextBlock Grid.Column="1" Text="{Binding ContentType}" Margin="12,0" VerticalAlignment="Center" TextTrimming="CharacterEllipsis" /><TextBlock Grid.Column="2" Text="{Binding Size}" Margin="12,0" VerticalAlignment="Center" /><Grid Grid.Column="3"><Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="40"/></Grid.ColumnDefinitions><TextBlock Text="{Binding Hash}" Margin="12,0" FontFamily="Consolas" VerticalAlignment="Center" TextTrimming="CharacterEllipsis" ToolTip="{Binding Hash}" /><Button Grid.Column="1" Style="{StaticResource CopyButton}" Tag="{Binding Hash}" IsEnabled="{Binding CanCopyHash}" /></Grid></Grid></Border></DataTemplate></ItemsControl.ItemTemplate></ItemsControl><TextBlock x:Name="AttachmentEmpty" Grid.Row="1" Text="Not present" Margin="12" Foreground="#778481" /></Grid></Grid></Border>
<Border x:Name="EmbeddedSection" Grid.Row="5" Style="{StaticResource Section}" Margin="0,12,0,0" Visibility="Collapsed"><Grid><Grid.RowDefinitions><RowDefinition Height="36" /><RowDefinition Height="Auto" /></Grid.RowDefinitions><Border Background="#062A2D" CornerRadius="5,5,0,0"><TextBlock Text="Embedded Messages" Style="{StaticResource SectionTitle}" /></Border><ItemsControl x:Name="EmbeddedList" Grid.Row="1" ItemTemplate="{StaticResource ValueRowTemplate}" /></Grid></Border>
<Border x:Name="NotesSection" Grid.Row="6" Style="{StaticResource Section}" Margin="0,12,0,0" Visibility="Collapsed"><Grid><Grid.RowDefinitions><RowDefinition Height="36" /><RowDefinition Height="Auto" /></Grid.RowDefinitions><Border Background="#062A2D" CornerRadius="5,5,0,0"><TextBlock Text="Analysis Notes" Style="{StaticResource SectionTitle}" /></Border><ItemsControl x:Name="NotesList" Grid.Row="1"><ItemsControl.ItemTemplate><DataTemplate><Border BorderBrush="#E2E8E5" BorderThickness="0,0,0,1" MinHeight="34"><TextBlock Text="{Binding}" Margin="12,7" TextWrapping="Wrap" VerticalAlignment="Center" /></Border></DataTemplate></ItemsControl.ItemTemplate></ItemsControl></Grid></Border></Grid>
</ScrollViewer>
</Grid>
</Window>
'@
try { $window = [System.Windows.Markup.XamlReader]::Parse($xaml) } catch { [void][System.Windows.MessageBox]::Show('PhishFry could not open its interface.', 'PhishFry'); return }
$ui = @{}
foreach ($name in ([xml]$xaml).SelectNodes('//*[@*[name()="x:Name"]]')) {
    $control = $window.FindName($name.GetAttribute('Name', 'http://schemas.microsoft.com/winfx/2006/xaml')); if ($null -ne $control) { $ui[$control.Name] = $control }
}
$ui.MinimizeButton.Add_Click({ $window.WindowState = 'Minimized' })
$ui.MaximizeButton.Add_Click({ $window.WindowState = if ($window.WindowState -eq 'Maximized') { 'Normal' } else { 'Maximized' } })
$window.Add_StateChanged({
    $isMaximized = $window.WindowState -eq 'Maximized'; $ui.MaximizeGlyph.Visibility = if ($isMaximized) { 'Collapsed' } else { 'Visible' }; $ui.RestoreGlyph.Visibility = if ($isMaximized) { 'Visible' } else { 'Collapsed' }
})
$ui.CloseButton.Add_Click({ $window.Close() })
function Show-Error {
    param([string]$Message); [void][System.Windows.MessageBox]::Show($window, $Message, 'PhishFry', 'OK', 'Error')
}
function Show-Analysis {
    param([object]$Analysis)
    $hideMissing = $null -ne $Analysis
    if (-not $hideMissing) { $Analysis = New-AnalysisResult }
    foreach ($section in 'Overview', 'Metadata') {
        $ui[$section + 'List'].ItemsSource = @(foreach ($entry in $Analysis.$section.GetEnumerator()) {
            $value = [string]$entry.Value
            if ($hideMissing -and $value -eq 'Not present') { continue }
            [pscustomobject]@{
                Label = [string]$entry.Key
                Value = $value
                CanCopy = ($section -eq 'Metadata' -or $entry.Key -eq 'EML SHA-256') -and $value -notin @('Not present', 'Decode failed', 'Hash failed')
            }
        })
    }
    foreach ($method in 'SPF', 'DKIM', 'DMARC') {
        $control = $ui[$method + 'Status']
        $control.Text = $Analysis.Authentication[$method]
        $color = switch ($control.Text) {
            'PASS' { '#367A5A' }
            'FAIL' { '#BE4D4D' }
            { $_ -in 'NONE', 'Not present' } { '#778481' }
            default { '#C98236' }
        }
        $control.Foreground = [System.Windows.Media.SolidColorBrush]::new([System.Windows.Media.ColorConverter]::ConvertFromString($color))
    }
    $ui.UrlList.ItemsSource = @($Analysis.Urls); $ui.AttachmentGrid.ItemsSource = @($Analysis.Attachments)
    $ui.EmbeddedList.ItemsSource = @(ConvertTo-EmbeddedRows -Embedded @($Analysis.Embedded)); $ui.NotesList.ItemsSource = @($Analysis.Notes)
    $ui.EmbeddedSection.Visibility = if (@($ui.EmbeddedList.ItemsSource).Count) { 'Visible' } else { 'Collapsed' }
    $ui.NotesSection.Visibility = if (@($Analysis.Notes).Count) { 'Visible' } else { 'Collapsed' }
    foreach ($section in 'Url', 'Attachment') {
        $items = if ($section -eq 'Url') { $Analysis.Urls } else { $Analysis.Attachments }
        $ui[$section + 'Empty'].Visibility = if (@($items).Count) { 'Collapsed' } else { 'Visible' }
    }
}
$window.AddHandler([System.Windows.Controls.Button]::ClickEvent, [System.Windows.RoutedEventHandler]{
    param($eventSource, $routedEventArgs)
    $button = $routedEventArgs.Source
    if ($button -isnot [System.Windows.Controls.Button] -or $button.ToolTip -ne 'Copy value') { return }
    $value = [string]$button.Tag
    if (-not [string]::IsNullOrWhiteSpace($value) -and $value -notin @('Not present', 'Decode failed', 'Hash failed')) {
        try { [System.Windows.Clipboard]::SetText($value) }
        catch { Show-Error -Message 'The value could not be copied.' }
    }
    $routedEventArgs.Handled = $true
})
$ui.ChooseButton.Add_Click({
    $dialog = [Microsoft.Win32.OpenFileDialog]@{ Title = 'Choose an EML file'; Filter = 'Email message (*.eml)|*.eml'; Multiselect = $false; CheckFileExists = $true }
    try { $selected = $dialog.ShowDialog($window) }
    catch {
        Show-Error -Message 'The file picker could not be opened.'
        return
    }
    if ($selected -ne $true) { return }
    $validation = Test-EmlFile -Path $dialog.FileName
    if (-not $validation.Valid) {
        Show-Error -Message $validation.Message
        return
    }
    $ui.FilePathBox.Text = $dialog.FileName
    $ui.AnalyzeButton.IsEnabled = $true
    Show-Analysis
})
$ui.AnalyzeButton.Add_Click({
    $validation = Test-EmlFile -Path $ui.FilePathBox.Text
    if (-not $validation.Valid) {
        $ui.AnalyzeButton.IsEnabled = $false
        Show-Error -Message $validation.Message
        return
    }
    foreach ($name in 'AnalyzeButton', 'ChooseButton', 'ClearButton') { $ui[$name].IsEnabled = $false }
    [System.Windows.Input.Mouse]::OverrideCursor = [System.Windows.Input.Cursors]::Wait
    Show-Analysis
    try { Show-Analysis -Analysis (Invoke-PhishFryAnalysis -Path $ui.FilePathBox.Text) }
    catch {
        Show-Analysis
        Show-Error -Message $_.Exception.Message
    }
    finally {
        [System.Windows.Input.Mouse]::OverrideCursor = $null
        foreach ($name in 'ChooseButton', 'ClearButton') { $ui[$name].IsEnabled = $true }
        $ui.AnalyzeButton.IsEnabled = (Test-EmlFile -Path $ui.FilePathBox.Text).Valid
    }
})
$ui.ClearButton.Add_Click({
    $ui.FilePathBox.Text = ''
    $ui.AnalyzeButton.IsEnabled = $false
    Show-Analysis
})
Show-Analysis
[void]$window.ShowDialog()
