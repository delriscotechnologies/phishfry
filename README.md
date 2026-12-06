<p align="center">
  <img src="assets/phishfry-logo.png" alt="PhishFry" width="420">
</p>

<p align="center">
  Local EML evidence analysis for email security and forensic review.
</p>

---

PhishFry is a PowerShell utility for inspecting evidence contained in EML files. It presents message headers, reported authentication results, sender evidence, URLs, and attachment hashes in a simple WPF interface.

The parser runs locally and does not contact external analysis services, open URLs, or execute attachments. The file picker is a Windows dialog: browsing a network location can contact that location before script validation. UNC paths, mapped network drives, and detected reparse points are rejected for analysis; copy the EML to a local drive first.

> PhishFry analyzes supported EML and MIME structures stored locally. Nothing is uploaded.

## Install

Use Windows PowerShell 5.1. No additional modules are required.

```powershell
git clone https://github.com/delriscotechnologies/phishfry.git
cd phishfry
.\PhishFry.ps1
```

Choose an .eml file, select **Analyze**, and review the results. Files larger than 50 MB are rejected.

If your organization restricts PowerShell execution, follow its approved execution policy and code-signing requirements.

Without the interface, pass a path and PhishFry prints the same evidence as JSON:

```powershell
.\PhishFry.ps1 -Path .\message.eml > result.json
```

Exit code `0` means the analysis completed; `2` means the file was rejected or a hard limit was reached, with the reason on stderr.

## What it does

1. Reads the selected .eml file into memory, hashes it, and parses its headers and MIME structure.
2. Decodes supported Base64 and quoted-printable content, and headers sent as raw UTF-8.
3. Extracts HTTP/HTTPS strings and HTML `href`, `src`, and `action` attributes from message bodies and from HTML and SVG attachments, decoding HTML entities without rendering HTML.
4. Calculates SHA-256 hashes for attachments without writing them to disk.
5. Reads attached messages (`message/rfc822`), such as a reported phish forwarded as an attachment, and shows their headers, URLs, and attachments.

## Output

| Section | Evidence shown |
| --- | --- |
| Overview | Subject, date, From, To, Cc, and the SHA-256 of the .eml file |
| Reported Authentication | SPF, DKIM, and DMARC results reported in the message headers |
| Sender Evidence | From and Sender domains, Return-Path, Reply-To, the oldest `Received` host and IP, and the `Authentication-Results` server ID used |
| URLs | Unique HTTP and HTTPS URLs found in text, HTML, and SVG parts, including those of attached messages |
| Attachments | Filename, content type, decoded size, and SHA-256 hash |
| Embedded Messages | Subject, sender, authentication results, and sender evidence of each attached message |
| Analysis Notes | Parts that were malformed, skipped, or read with a fallback |

Copy buttons copy individual evidence values to the Windows clipboard.

## Demo

![PhishFry interface](assets/phishfry-gui.png)

## Scope and limits

- PhishFry is intended for safe, local triage of .eml files without interacting with potentially malicious content.
- URLs, IP addresses, sender information, and attachment hashes are extracted as evidence for approved investigation workflows.
- URLs are never opened, and attachments are never executed by PhishFry.
- SPF, DKIM, and DMARC values are reported from existing email headers and are not independently verified. Only `Authentication-Results` headers with the same server ID as the topmost one are used; check that this ID belongs to your receiving server. A forged header that copies that ID is not detected.
- SHA-256 hashes can be used to investigate attachments without opening them, but a hash alone does not determine whether a file is safe.
- Attachment hashes cover the decoded attachment bytes; only the MIME boundary's framing newline is removed.
- Contradictory authentication results show `Conflicting`; unrecognized syntax shows `Unrecognized`. Multiple or invalid sender mailboxes show `Decode failed` instead of selecting a domain arbitrarily.
- Malformed parts do not stop the analysis: a missing closing boundary, an invalid content type or disposition, an unknown charset, or an undecodable text part is listed under Analysis Notes, and the rest of the message is still analyzed. Attachment transfer-decoding failures remain visible in their rows.
- Exceeding the nesting or part-count limit stops the analysis with an error, and no partial result is shown.
- Input is limited to 50 MiB, MIME nesting to 30 levels, and MIME entity count to 10,000. File size is also checked on the open read handle. These limits do not guarantee a particular runtime or memory footprint.
- URL extraction is lexical, not a complete HTML parser. It preserves URL punctuation and does not resolve relative URLs, execute JavaScript, parse CSS semantics, or fetch external content. Plain-text sentence punctuation can be included in a candidate URL.
- Analysis runs synchronously. Windows/WPF responsiveness and peak memory have not been measured.
- Local-path checks reduce accidental remote reads; they do not make the Windows picker offline or eliminate path-replacement races.

See [SECURITY.md](SECURITY.md) for security and vulnerability-reporting guidance.

## License

PhishFry is available under the [MIT License](LICENSE).
