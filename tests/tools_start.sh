#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
# Asks every installed tool for its help, to see that it can start. It reaches no
# target. Used by .github/workflows/installer.yml after a real installation.
export PATH="$HOME/.local/share/netspion/tools/bin:$PATH:/usr/sbin:/sbin"
failed=0
try() {
  local output code
  output=$(timeout 90 "$@" 2>&1 </dev/null); code=$?
  # 124: too slow; 126 and 127: cannot run; 128 to 159: killed. Several tools answer 255 to a request for help.
  if { [ $code -ge 124 ] && [ $code -lt 160 ]; } || [ -z "$output" ] ||
    grep -qE "Traceback|ModuleNotFound|LoadError|cannot load such|Can't locate|not found|No such file|GLIBC|Permission denied" <<<"$output"; then
    printf '✗ %s\n%s\n' "$*" "$(tail -n 12 <<<"$output")"; failed=1
  else printf '✓ %-28s %s\n' "$1" "$(grep -m1 '[[:alnum:]]' <<<"$output" | cut -c1-90)"; fi
}
for tool in subfinder httpx-toolkit katana nuclei getallurls findomain amass; do try $tool --version; done
for tool in theHarvester dnsrecon wafw00f sublist3r sqlmap netexec crackmapexec certipy-ad bloodhound-ce-python enum4linux-ng \
  ldapdomaindump crowbar hashid commix impacket-secretsdump impacket-GetUserSPNs impacket-ntlmrelayx impacket-smbserver \
  responder enum4linux dnsenum wpscan searchsploit gobuster gitleaks assetfinder nmap; do try $tool --help; done
try whatweb --version; try ffuf -V; try lbd; try hashcat --version; try john; try hydra -h; try aircrack-ng --help; try hostapd -v; try dnsmasq --version
try lighttpd -v; try reaver -h; try wget --version; try smbclient --version; try dig -v; try whois --version; try nc -h; try msfvenom --help
printf '5f4dcc3b5aa765d61d8327deb882cf99\n' | timeout 30 hash-identifier 2>&1 | grep -q MD5 && echo '✓ hash-identifier' || { echo '✗ hash-identifier'; failed=1; }
found=$(searchsploit --disable-colour tomcat 2>&1 </dev/null)
if grep -qi 'apache tomcat' <<<"$found"; then echo '✓ searchsploit finds entries'; else printf '✗ searchsploit\n%s\n' "$(head -n 12 <<<"$found")"; failed=1; fi
exit $failed
