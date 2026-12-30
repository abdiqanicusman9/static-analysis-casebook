# static-analysis-casebook

Two things I examined without running them: a packed Windows trojan, and a PHP inventory system with holes in its login. For both there is more than a report here. The findings can be checked, and the attacks can be repeated.

I did the analysis in 2025 for the Information Assurance course at Universiti Utara Malaysia. In December 2026 I went back, built the tools and tests, and corrected what I had got wrong.

## Case 1: a trojan of 3 KB

`sample_01-02.exe`, flagged by 58 of 72 scanners on VirusTotal. It is a known training sample (Lab01-02 from the book *Practical Malware Analysis*).

![PEStudio shows nine imports](case-1-trojan/img/imports.png)

- It is packed with UPX. Six of its nine visible imports belong to the unpacker and say nothing about the trojan.
- What's left: it can install a Windows service (`CreateServiceA`) and go online (`InternetOpenA`).
- Between the compressed bytes are pieces of a service name, `MalService`, and of a web address.

**[The whole analysis](case-1-trojan/README.md)**, with the parts I got wrong in 2025.

[petriage.py](case-1-trojan/petriage.py) does this kind of first look for any Windows program. Plain Python, reads only.

| Test | Result |
|---|---|
| Import hash of the nine imports in my screenshot | same as PEStudio showed, `096aa05b…` |
| Import hash of 600 programs from Windows, compared with pefile | 600 of 600 the same |
| Normal programs wrongly called packed | 0 of 600 |
| Normal programs hit by the YARA rules | 0 of 600 |
| Harmless program packed with the real UPX | recognised, 62 imports shrink to 7 |

## Case 2: a login that lets everybody in

I read three files of a PHP and MySQL inventory system. The system isn't mine to publish, so [vulnerable](case-2-php/vulnerable) is a small rebuild around the lines from my report, and [fixed](case-2-php/fixed) has the repairs. [attacks.py](case-2-php/attacks.py) attacks both.

| Attack | Vulnerable | Fixed |
|---|---|---|
| Log in without a password | works, as admin | fails |
| Delete every account with one request | works, 0 of 3 left | fails |
| Change every account with one request | works | fails |
| Clerk becomes admin | works | fails |
| Run a script through an error message | fails | fails |
| Run a script if the server repeats input | works | fails |
| Another website deletes an account | works | fails |
| Learn paths and SQL from an error | works | fails |
| Register with the password 123 | works | fails |
| Keep a session number through login | works | fails |
| Guess stored passwords quickly | works | fails |

The test also found two ordinary bugs. Nobody called O'Neil could be saved, and whoever registered could never log in. **[What was wrong and why](case-2-php/README.md)**

## Run it

```
git clone https://github.com/abdiqanicusman9/static-analysis-casebook
cd static-analysis-casebook
python case-1-trojan/petriage.py C:\Windows\System32\notepad.exe
```

The tests need `pip install pytest pefile yara-python pysigma`, then `python -m pytest tests`. The PHP case needs PHP, MySQL and Chrome. [The workflow](.github/workflows/tests.yml) shows every step, and GitHub repeats all of it on each change.

There is no malware in this repository. The tests use a [stand-in](tests/replica.py) with the same import table and strings and no code, built in memory only. `vulnerable` is unsafe on purpose, so keep it on your own computer.

MIT license.
