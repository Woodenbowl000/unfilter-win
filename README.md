# Unfilter for Windows

The Windows version of [Unfilter](https://github.com/Woodenbowl000/unfilter), our ByeDPI-style tool that gets past DPI
(deep packet inspection) site blocking. It uses the same engine design as the Android app, rewritten in C for Windows,
behind a one-button window and a tray icon.

Filters usually read the site name from the first packet of each connection (the TLS ClientHello SNI, or the HTTP `Host`
header). Unfilter reshapes that packet on your PC so the filter can't read it, while the real server still receives the
exact bytes. There is no remote server: traffic goes straight to the sites, your IP address doesn't change, and it is not
a privacy VPN.

* One native `unfilter.exe` (about 300 KB). No installer, no driver, no admin rights, no .NET or other runtime.
* Turning it on starts a local proxy (SOCKS5, SOCKS4 and HTTP, all on `127.0.0.1:1080`) and points the Windows proxy
  setting at it, so Edge, Chrome and Firefox use it automatically. Your previous proxy setting comes back when you turn it
  off. It also comes back at the next start if Unfilter was killed while on.
* Closing the window while it is on keeps it running in the tray.

## How Windows differs from Android

| | Android | Windows |
|---|---|---|
| Catching traffic | `VpnService` + hev-socks5-tunnel: every app | the Windows proxy setting: browsers and apps that follow it (others can use the SOCKS5/HTTP proxy directly) |
| Fake packet | `vmsplice` + `splice` of a page, then rewrite it (`fake.c`) | zero-copy `WSASend` with `SO_SNDBUF = 0`, then rewrite the buffer (`wire.c`) |
| Relay after the first packet | one epoll thread, `splice()` | one I/O completion port thread, overlapped I/O (`relay.c`) |
| "Is it on the wire yet?" | `TCP_INFO.tcpi_notsent_bytes` | `SIO_TCP_INFO` → `BytesOut` |
| Default method | Record split + disorder | **Disorder + TLS 1.3 label** (see below) |

A whole-PC mode that needs no proxy setting (WinDivert, like GoodbyeDPI/zapret) is planned as an optional, admin-only
mode. It needs a kernel driver that antivirus tools often flag, which is why the proxy mode comes first.

### The fake packet on Windows

Windows has no `splice`, so the trick needs another way to change data that TCP has already sent. It was measured against
`example.com:80`, sending a decoy `XYZ ` in front of the real `GET `:

| how the decoy is sent | decoy TTL 64 (reaches the server) | decoy TTL 2 (dies on the way) |
|---|---|---|
| plain `send()`, then change our copy | 405 | **405**: the retransmission repeats the decoy, because Windows copied it |
| `TransmitFile` from a temp file (what ByeDPI's Windows build does) | 400 | 400: the decoy never left (`BytesOut` didn't count it) |
| **`SO_SNDBUF = 0` + overlapped `WSASend`, then change the buffer** | **405** | **200**: one retransmission, carrying `GET` |

With a zero send buffer, Windows sends straight from the application's buffer and keeps using it until the server
acknowledges the data, retransmissions included. So Unfilter sends the decoy from its own buffer with a short TTL, waits
until `SIO_TCP_INFO` shows it on the wire, writes the real bytes into the same buffer, and restores the TTL. The send
buffer is then set back to 1 MB.

This works for decoys from 4 to 2000 bytes. `unfilter-cli fake-test` repeats the proof. Its decoy reaches the server at
exactly the measured hop count: on this network, Google and YouTube are 10 hops away (decoys with TTL 2–9 die, TTL 10+
arrive), Wikipedia 11, and example.com 13.

One Windows catch: if the relay posts an overlapped receive while that zero-copy send is still waiting for its
acknowledgement, Windows aborts the connection (`STATUS_CONNECTION_ABORTED`). So the proxy waits for the acknowledgement
before handing the connection over. That is about one round trip, because the rest of the hello is already out and the
server's SACKs bring the retransmission quickly.

### Why the default differs: Microsoft's servers ignore record fragmentation

Niere et al. found that 92.8% of servers accept a ClientHello split over several TLS records. On Windows, the other 7%
includes most of Microsoft. Tested here with record split (`tlsrec`), each failed with silence, then a 12 s timeout:

`login.live.com`, `outlook.office.com`, `teams.microsoft.com`, `www.office.com`, `update.microsoft.com`, `edge.microsoft.com`

The same sites opened fine with disorder, split, the TLS 1.3 record label and the fake packet. Google, Amazon, Apple,
Netflix, WhatsApp, Cloudflare, Bing, MSN and Xbox accepted record splitting.

With "Record split + disorder" as the default, Windows' own background connections (sign-in, Edge, Office, telemetry)
each stalled for auto mode's 4-second check before it moved on. So the Windows default is **Disorder + TLS 1.3 label**:
the first byte is sent late (ByeDPI's classic `-d1`), and the record-layer version is 0x0304, which 99.1% of servers
accept (Niere et al.) and which fragments nothing. It opened all 13 test sites, Microsoft's included. Record splitting is
still one click away, and it is auto mode's first fallback for any site a filter blocks.

## Features (same as Android)

* **Methods**: split, multisplit, disorder, out-of-band byte, TLS record fragmentation, TLS 1.3 record label, fake
  packet (realistic decoy: same-length harmless domain, fresh random and session id), HTTP Host disguise, and their
  combinations. That makes 19 presets, plus a custom method in the same text format as the Android app
  (`cuts=DISORDER@START+1;http=1;rv13=1`).
* **Measured decoy range**: one TCP connection per TTL from 1 to 32 at once. The smallest TTL that connects is the hop
  count, and the decoy uses hops − 2 (at most 12). Servers within 3 hops get a split instead.
* **Auto mode** (on by default): on ports 80 and 443 the proxy holds back the server's first answer. A reset, silence
  (4 s), a TLS alert or a redirect to another domain counts as blocked, and the first packet is replayed with the next
  method, up to 6 tries. What worked is remembered per site in `learned.txt`.
* **Site rules**: pin a method, or "No tricks", to a site and its subdomains. The window also lists what auto mode
  learned, with Pin and Forget.
* **Find what works**: tries every method on your test sites through private proxies, using real TLS with certificate
  checks (WinHTTP). Sites that don't even answer a harmless name are reported as blocked by IP address, which no trick
  can fix.
* **Encrypted DNS**: names are resolved over DNS-over-HTTPS (Cloudflare by default; Google, Quad9 and AdGuard are also
  offered), with plain DNS and then Windows as fallbacks. Browsers going through the proxy send it names, so their
  lookups don't touch your ISP's DNS.
* Settings live in `%APPDATA%\Unfilter\` (`settings.ini`, `rules.txt`, `learned.txt`). "Start with Windows" adds a
  per-user Run entry that starts it in the tray.

## Command line

`unfilter-cli.exe` is the same engine without the window:

```
unfilter-cli                         run the proxy with your saved settings (Ctrl+C to stop)
unfilter-cli --method tlsrec --sysproxy -v
unfilter-cli presets                 list the methods
unfilter-cli find youtube.com,x.com  try every method on these sites
unfilter-cli probe discord.com --method fake
unfilter-cli hops wikipedia.org      measure the distance to a server
unfilter-cli resolve example.com     look a name up the way the proxy does
unfilter-cli fake-test               prove the fake packet goes out and is then replaced
```

## Results on the test PC (Windows 11, Pakistan, same Wi-Fi as the Android tests)

* `find` (10 sites): every one of the 19 methods opened all 9 reachable sites. telegram.org was found to be blocked by
  IP address, as on Android. Nothing on the list is blocked by name on this network right now.
* Through the window: turning it on set the Windows proxy, and Edge (headless, its own profile) loaded YouTube, Outlook,
  Discord, Wikipedia and microsoft.com through it. Turning it off and exiting restored the previous setting.
* `test_core.exe`: 2758 checks pass (below).

## Build

Needs the [llvm-mingw](https://github.com/mstorsjo/llvm-mingw) toolchain (for the Windows headers and libraries) and a
clang that runs on your PC. `build.sh` uses the Android NDK's clang when it finds one, because it is signed. On PCs where
Smart App Control is on, unsigned programs (llvm-mingw's own clang, and Unfilter itself until it is code-signed) are
blocked from running.

```
python tools/make_icons.py     # only if you change the icon
bash build.sh                  # build/unfilter.exe, build/unfilter-cli.exe, build/test_core.exe
build/test_core.exe
```

`test_core.exe` needs no internet. It checks:

* every preset, with the name first or last in the hello, leaves the handshake bytes exactly as written and only
  re-frames them (port of the Android `PlannerTest`);
* decoy names have the same length, with legal labels;
* the strategy text format matches Android's;
* site rules (subdomains, most specific wins, no lookalikes);
* auto mode's answer checks;
* DNS parsing, including a truncated answer.

Against local servers it also checks:

* SOCKS5, SOCKS4a and HTTP CONNECT;
* plain `GET http://…` proxy requests, rewritten to origin form;
* protocols where the server speaks first;
* half-close;
* a 1-byte first packet followed at once by more (20/20 intact);
* 32 parallel 4 MB echo transfers through the relay, all intact;
* auto mode against a stand-in filter that resets hellos carrying the name in one piece: it recovers, remembers, starts
  with the learned method next time, learns nothing for open sites, and leaves pinned "No tricks" sites alone.

## Research behind the methods

* Niere, Lange, Merget, Somorovsky, *Transport Layer Obscurity: Circumventing SNI Censorship on the TLS-Layer*, IEEE S&P
  2025 ([PDF](https://censorbib.nymity.ch/pdf/Niere2025a.pdf)): record fragmentation and the TLS 1.3 record label against
  the GFW and Iran, and how many servers accept them.
* Bock et al., *Geneva* (CCS 2019): TCP segmentation as the client-side strategy that works across censors.
* [ByeDPI](https://github.com/hufrea/byedpi) and [zapret](https://github.com/bol-van/zapret): the split, disorder and
  decoy designs. [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) for the WinDivert approach planned next.
* Amnesty International, *Shadows of Control* (2025): Pakistan's DPI is linked to Geedge Networks, which is a reason to
  expect GFW-style parsing.
