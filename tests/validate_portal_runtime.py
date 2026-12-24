# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Optional parser-only portal gate; never starts HTTP/AP or invokes cowpatty.

python tests/validate_portal_runtime.py --php /path/php --php-cgi /path/php-cgi --lighttpd /path/lighttpd --modules /path/modules
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from Wifi.portal import prepare_portal


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--php", required=True)
    parser.add_argument("--php-cgi", required=True)
    parser.add_argument("--lighttpd", required=True)
    parser.add_argument("--modules", required=True)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="netspion-parser-") as folder:
        root = Path(folder)
        capture = root / "dummy.cap"
        capture.write_bytes(b"parser fixture only")
        config = prepare_portal(root / "laboratorio-é", "ZTE-Antel", "lab-fixture", capture)
        endpoint = config.parent / "www" / "check.php"
        # A locally extracted runtime has no system alternatives symlink. The
        # parser fixture uses its explicit executable without starting FastCGI.
        config.write_text(config.read_text(encoding="utf-8").replace(
            '"/usr/bin/php-cgi"', json.dumps(options.php_cgi, ensure_ascii=False)), encoding="utf-8")
        subprocess.run([options.php, "-n", "-l", str(endpoint)], check=True, timeout=10)
        parsed = subprocess.run([options.lighttpd, "-m", options.modules, "-tt", "-f", str(config)],
                                check=True, timeout=10, capture_output=True, text=True)
        if "invalid" in parsed.stderr.lower() or "error" in parsed.stderr.lower():
            raise AssertionError("lighttpd parser reported: " + parsed.stderr)
        for method, post in (("GET", {}), ("POST", {}), ("POST", {"pass_value": ["not-a-string"]})):
            # All fixtures are rejected before the proc_open branch.
            program = ('$_SERVER["REQUEST_METHOD"]=' + json.dumps(method) + ';'
                       '$_POST=json_decode(' + json.dumps(json.dumps(post)) + ',true);'
                       'include ' + json.dumps(str(endpoint), ensure_ascii=False) + ';')
            result = subprocess.run([options.php, "-n", "-r", program], check=True,
                                    timeout=10, capture_output=True, text=True)
            if result.stdout.strip() != '"error"':
                raise AssertionError(f"Unexpected response for {method}: {result.stdout!r}")
        # Exercise temporary cleanup on verifier failure with the process API
        # disabled at interpreter level: this cannot invoke the real binary.
        fixture = "disposable-lab-fixture"
        program = ('$_SERVER["REQUEST_METHOD"]="POST";'
                   '$_POST=["pass_value"=>' + json.dumps(fixture) + '];'
                   'include ' + json.dumps(str(endpoint), ensure_ascii=False) + ';')
        result = subprocess.run([options.php, "-n", "-d", "disable_functions=proc_open", "-r", program],
                                check=True, timeout=10, capture_output=True, text=True)
        if result.stdout.strip() != '"error"' or fixture in result.stdout + result.stderr:
            raise AssertionError("Verifier failure must not reveal its candidate")
        if list(config.parent.glob(".candidate-*")):
            raise AssertionError("Rejected/failed requests must not retain candidate files")
    print("PHP lint, lighttpd parser, and rejected-request gates passed; no service was started.")


if __name__ == "__main__":
    main()
