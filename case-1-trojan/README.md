# Case 1: sample_01-02.exe

Analysed on 7 November 2025 with PEStudio 9.61 and VirusTotal. The file was never started.

| | |
|---|---|
| SHA-256 | `c876a332d7dd8da331cb8eee7ab7bf32752834d4b2b54eaa362674a2a48f64a6` |
| Import hash | `096aa05b8a2e1f2dc66fc73a1a978a7b` |
| Size | 3,072 bytes |
| Type | 32-bit console program, Visual Studio 6.0, packed with UPX |
| Built | 19 January 2011, 16:10:41, if the header tells the truth |
| VirusTotal | 58 of 72, family names ulise, startpage, trojanclicker |

VirusTotal also knows it as `Lab01-02.exe`, a training sample from the book *Practical Malware Analysis*.

## It is packed

![PEStudio's list of indicators](img/indicators.png)

- The sections are called UPX0, UPX1 and UPX2, and the text `UPX!` is in the file.
- UPX0 takes no space in the file but gets memory that can be written and run. That's where the real program will be unpacked.
- The program starts in UPX1, a section it can overwrite.
- There are nine imports. A program that does anything useful has more.

## What the imports say, and what they don't

| Import | Belongs to |
|---|---|
| LoadLibraryA, GetProcAddress, VirtualProtect, VirtualAlloc, VirtualFree, ExitProcess | the UPX unpacker |
| CreateServiceA | the trojan: installs a Windows service, so it can start with Windows ([T1543.003](https://attack.mitre.org/techniques/T1543/003/)) |
| InternetOpenA | the trojan: goes online ([T1071.001](https://attack.mitre.org/techniques/T1071/001/)) |
| exit | the C library |

To test this I packed a harmless program of my own with UPX 4.2.4. Its 62 imports became 7, four for the unpacker and one for each other library. After unpacking, all 62 were back ([numbers](upx-check.json)). So the trojan surely has more functions than the three shown here.

## Pieces of text

![Strings in PEStudio](img/strings.png)

Compression leaves short pieces readable: `MalService`, then `http://w`, `warean`, `ysisbook.co`, `om#Int6net Explo!r 8FEI`. They fit `http://www.malwareanalysisbook.com` and a browser name like Internet Explorer 8. The same address appears in VirusTotal's community graphs for this file.

![VirusTotal: 58 of 72](img/virustotal.png)

## What I would say to an incident team

A small trojan that installs itself as a service and opens a web address, most likely to produce clicks. Look for:

- the two hashes above
- a new service called MalService (event 7045), see the [Sigma rule](rules/malservice_installed.yml)
- requests to malwareanalysisbook.com from machines where nobody reads about malware

The [YARA rules](rules/sample_01_02.yar) find the packed file, the unpacked one, and as a hunting rule any UPX-packed program that can install a service and go online.

## Corrections to my 2025 report

- **VirtualAlloc and VirtualProtect are not evidence against the trojan.** I had listed VirtualAlloc as one of three malicious functions. It belongs to UPX, which also packs honest programs.
- **"Remote access trojan" was a guess.** Nothing I saw supports remote control. The scanners say clicker and downloader.
- **I wrote that the imports are delay-loaded.** PEStudio lists all nine as normal (implicit) imports.

## What's missing

- I didn't unpack the file, and I don't have it any more. What it does after starting comes from hints, not from watching it.
- The rules were tested on a stand-in built from my screenshots, on 600 normal programs and on a harmless packed one. Not on the sample itself.
- `petriage.py` knows UPX by name and other packers only by their general signs. The 600 normal programs all come from one Windows 11 computer.

```
python petriage.py suspicious.exe          # add --json for the full result
python measure.py C:\Windows\System32      # repeat the test with 600 programs (needs pefile and yara-python)
```
