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

`Conflicting`, `Unrecognized`, and `Decode failed` mark contradictory, unparseable, or ambiguous values instead of picking one. Copy buttons copy individual evidence values to the Windows clipboard.

## Demo

![PhishFry interface](assets/phishfry-gui.png)

## Scope and limits

- SPF, DKIM, and DMARC are read from the headers, not verified. Only `Authentication-Results` headers with the topmost server ID are used; confirm that ID is your receiving server, because a forged header that reuses it is not detected.
- The oldest `Received` host and IP are investigative evidence, not proof of origin.
- Attachment hashes cover the decoded bytes. They identify a file; they do not say whether it is safe.
- URL extraction is lexical: no HTML rendering, script execution, or relative-URL resolution.
- Input is limited to 50 MiB, 30 MIME levels, and 10,000 parts; beyond that the analysis stops. Other malformed parts are listed under Analysis Notes and the rest of the message is still analyzed.

See [SECURITY.md](SECURITY.md) for security and vulnerability-reporting guidance.

## License

PhishFry is available under the [MIT License](LICENSE).
