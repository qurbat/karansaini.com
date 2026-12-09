---
title: "Unauthenticated file system enumeration in eMudhra emBridge"
date: 2026-11-13T19:55:00+05:30
author: Karan Saini
excerpt: emBridge exposes an unauthenticated local API running as LocalSystem. Any local process, or a web page served from the LAN, can abuse it to list the victim's drives and directories with system privileges.
layout: post
permalink: /embridge/
categories:
  - Security
tags:
  - emudhra
  - embridge
  - local network access
  - windows
---

**Note (9 Dec 2026):** This post assumes the attacker's page is served from the target's LAN, as in that case the browser will not show a Local Network Access (LNA) permission prompt. The same bug can also be triggered from a page on the public internet, as long as the target allows the LNA prompt. 

# Introduction

This short blog post describes a vulnerability in emBridge (eMudhra Ltd.) versions 5.9.1.x to 5.9.3.x for Windows, which lets any local process, or a web page served from the LAN, enumerate the file system with LocalSystem privileges. This vulnerability is tracked as [CVE-2026-125659](https://www.cve.org/CVERecord?id=CVE-2026-125659).

![](/media/emudhra-logo.png){: width="300" }

I wasn't planning to write about this flaw since it is quite trivial. However, eMudhra has published an [advisory](https://web.archive.org/web/20261113124325/https://emudhra.com/en/post/cve-2026-125659) for it which frames the issue in a questionable manner, so I am documenting it for posterity.

I first teased this vulnerability on Twitter. If you haven't seen it, you can [click here](https://x.com/squeal/status/2116168531477983286) or watch the video below.

<video controls preload="metadata" playsinline width="100%">
  <source src="/media/embridge-lan-exploit.mp4" type="video/mp4">
</video>

## What is emBridge?
emBridge is eMudhra's client-side signing helper, used to sign with DSC tokens from the browser on Indian government and enterprise portals. On Windows, the package installs as a service named `emBridge`, which starts automatically, runs as **LocalSystem**, and serves an HTTPS REST API on ports `26769` and `26770`. The testing described below was done on emBridge for Windows 5.9.1.0.

While I only tested Windows, as per eMudhra's own advisory, the issue also affects the following macOS and Linux builds:

- macOS (x64): 3.2.4.x to 3.2.6.x
- Ubuntu (x64): 3.2.0.x to 3.3.0.x
- Red Hat (x64): 3.2.0.x to 3.3.0.x

## The issue

The API does not have authentication. Requests are instead wrapped in "encrypted" envelopes:

```
{"encryptedRequest": "<base64>", "encryptionKeyId": "<32 hex>"}
```

The AES key used for encryption is derived from `encryptionKeyId`, which is client-supplied. The value is looked up in a hardcoded dictionary of 10,001 keyId-to-passphrase pairs (`emBridge.Utility.EncryptionHelper.encryptionDictionary`) inside the emBridge binary, which is [ConfuserEx](https://github.com/yck1509/ConfuserEx)-obfuscated.

Since the dictionary is compiled into the product, anyone with a copy of the installer can trivially extract the dictionary and use it to build a valid request with the information above. Using a keyId extracted from the targeted binary, I built envelopes for the `ListToken`, `ListAllCert` and `GenrateCSR` endpoints, which were accepted by the service.

The API includes an `Access-Control-Allow-Origin: *` header in all responses, allowing pages from any origin to read response contents. The emBridge installer also writes `127.0.0.1 localhost.emudhra.com` to the hosts file and adds a locally generated CA (`CN=eMudhra Local CA`) to the machine and user Root stores. At least on Windows, this means that browsers will trust `https://localhost.emudhra.com:26769` without a warning.

Among the exposed controllers is `FileBrowserController`, with actions `GetDrives` and `GetContent(String BasePath)`. Since the service runs as LocalSystem, these actions can list even those directories that require elevated privileges.

## Non-admin to LocalSystem

On a standard, non-administrator account:

```
Get-ChildItem C:\Windows\System32\config                 -> UnauthorizedAccessException
GET /FileBrowser/GetContent?BasePath=C:\Windows\System32\config      -> lists Journal

Get-ChildItem C:\ProgramData\Microsoft\Windows\SystemData -> UnauthorizedAccessException
GET /FileBrowser/GetContent?BasePath=C:\ProgramData\Microsoft\Windows\SystemData -> lists S-1-5-18
```

In the example above, the operating system throws an `UnauthorizedAccessException` to the user, while calling the emBridge API returns the listing without a hitch. This means that any local process, regardless of privilege, can enumerate ACL-protected paths by abusing the service.

## From a web page

The API's wildcard CORS header means that any web page can also abuse the same flaw. To demonstrate, I served a web page from a second machine on my LAN (`http://192.168.29.177`) and opened it in Firefox on the target machine (`192.168.29.33`). Without prompting for local network access, the page read `/DSC/Version`, `/FileBrowser/GetDrives`, `/FileBrowser/GetContent` (`C:\Users`) and `/DSCClient/ListProviders`, and performed a recursive walk of every drive (file names and sizes), streaming it back to the attacker host.

A LAN peer hitting `https://<target-ip>:26769` directly will be blocked by Windows Firewall by default, even though the emBridge service listener is bound to `0.0.0.0`. This means that an attacker has to get the target to click on a URL in order to exploit the vulnerability. A page served from the public internet will be subject to the browser's Local Network Access (LNA) restrictions, so the exploit will only work if the target clicks "allow" on the LNA prompt. Pages served on the LAN do not produce a prompt.

## The advisory

eMudhra rates the issue Low impact and Low risk, describes it as "reconnaissance-grade metadata only", and states that exploitation requires all of the following:

> - "An affected version of emBridge is running on the user's computer.
> - An attacker hosts a malicious web page on the same local network as the user.
> - The user opens that page.
> - The user's browser does not enforce Local Network Access restrictions."

I don't fully agree about directory structures and file names being "non-sensitive metadata" (they can give away quite a lot of information in some circumstances), but let's move on. The fourth condition they describe (i.e., "the user’s browser does not enforce Local Network Access restrictions") is met by-default in the scenario they describe in the second condition.

## Local Network Access restrictions

LNA classifies requests based on the address space of the page and of the target. A page served from a LAN address is a *local* origin. `localhost.emudhra.com` resolves to `127.0.0.1`, which is a *loopback* target. At present, browsers do not gate local-to-loopback requests. The [WICG LNA specification](https://wicg.github.io/local-network-access/) notes that "Chromium only implements Local Network Access restrictions for public to local or loopback requests, and does not enforce the permission for cross-origin local requests." Microsoft's documentation for Edge states that "LNA restrictions don't yet apply to local->local or local->loopback requests."

Therefore, "a browser that does not enforce LNA" -- for a LAN-hosted page, which is a stated precondition for the attack -- is any current build of Chrome, Firefox, or Edge, with default configuration. I also verified this independently instead of relying solely on documentation.

| Attacker origin | Chrome | Firefox |
|---|---|---|
| HTTP, private LAN IP -> loopback | allowed, no prompt | allowed, no prompt |
| HTTPS, private LAN IP -> loopback | allowed, no prompt | allowed, no prompt |
| Public origin -> loopback | blocked (LNA) | blocked (LNA) |

LNA will only kick in when a page is served from the public internet, which is not the attack described above, nor the one described in eMudhra's advisory. While Chromium does intend to enforce LNA for local-to-loopback requests at some point ([WICG/local-network-access#17](https://github.com/WICG/local-network-access/issues/17)), no current version does this.

I do agree with eMudhra that the scope of this issue is narrow. The attacker needs to serve a page on the target user's LAN, and the target user needs to open it. However, the advisory disingenuously tries to narrow the scope further by listing LNA as a precondition, implying that in order for the attack to work, the target user would have had to **1.** disable an enabled-by-default browser protection, *or* **2.** use an insecure browser.

The advisory also does not mention the non-browser path. A local, unprivileged process can list privileged paths through the service without a browser or a LAN page being involved. 

As an aside: the eMudhra advisory, for some reason, does not credit me, while [CERT-In's vulnerability note](https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES01&VLCODE=CIVN-2026-0549) and the [CVE listing](https://www.cve.org/CVERecord?id=CVE-2026-125659) do.

## robots.txt

Another curiosity is that eMudhra's [robots.txt](https://web.archive.org/web/20261113124155/https://emudhra.com/robots.txt) contains a `Disallow:` entry for the advisory, which was published on 11 November 2026:

![emudhra.com/robots.txt, with a Disallow entry for the CVE-2026-125659 advisory](/media/emudhra-robots.png){: width="500" }
*emudhra.com/robots.txt as of 13 November 2026.*

This entry tells search engines not to crawl the advisory, making it unlikely to turn up when someone searches for the CVE or for emBridge. It is also the only post on the site which has been singled out this way. The rest of the list is admin, author, preview, preference and 404 pages. I thought this exclusion was worth a mention. :-)

## Remediation

The `FileBrowser` endpoints `GetDrives` and `GetContent` have been removed in emBridge 5.9.4 for Windows, 3.2.7 for macOS, and 3.3.1 for Ubuntu and Red Hat. It is unclear why these endpoints were ever present to begin with, but you should update emBridge if you have it installed.

The code used for the Proof of Concept video is available [here](https://gist.github.com/qurbat/65e9e0aba7e4f17c42317bc5f7e74846).

## Disclosure timeline

- 30 Oct 2026 - Reported to eMudhra via CERT-In
- 04 Nov 2026 - eMudhra acknowledged the report via CERT-In
- 06 Nov 2026 - CERT-In relayed that the issue was fixed in emBridge 5.9.4
- 11 Nov 2026 - eMudhra published its advisory for CVE-2026-125659
- 13 Nov 2026 - CERT-In published vulnerability note CIVN-2026-0549
- 13 Nov 2026 - Public disclosure
