#!/bin/sh
# Download the official validators used by tests/integration/test_evidence_formats_validation.py
# into $1 (default ./validators), check pinned hashes, and print the env vars the tests read.
# Needs curl, unzip, sha256sum, sha1sum; oscal-cli needs Java 11+.
set -eu
D=${1:-validators}
mkdir -p "$D/schemas" "$D/catalogs"

get() { # url file sha256
  curl -fsSL --retry 3 -o "$2" "$1"
  echo "$3  $2" | sha256sum -c - >/dev/null || { echo "hash mismatch: $2" >&2; exit 1; }
}

S=https://github.com/usnistgov/OSCAL/releases/download/v1.2.3
get $S/oscal_catalog_schema.json "$D/schemas/oscal_catalog_schema.json" ab95836e9e8dfeb6fde80007f6cc76fa3192f595d427c751a3f3923c3f474fc2
get $S/oscal_profile_schema.json "$D/schemas/oscal_profile_schema.json" 7c5ff5a92683b6a80ce6a3474dea04e0ea8680a4ecb60702ffa08ebfc677e6cb
get $S/oscal_ssp_schema.json "$D/schemas/oscal_ssp_schema.json" 99b1bee2df5604a7d4f1faeab43148e0bd4c4a1f513cd0d2d0c7896aa216a1e7
get $S/oscal_assessment-plan_schema.json "$D/schemas/oscal_assessment-plan_schema.json" ea687b9d0ab1d84c9cb11ee0a5e22b17956fe892ee93f5acca937bef81d23ea2
get $S/oscal_assessment-results_schema.json "$D/schemas/oscal_assessment-results_schema.json" 4034e2032332dbf597e59e0646ec16c2c31df992962490371e91f47b219ff42c
get $S/oscal_mapping_schema.json "$D/schemas/oscal_mapping_schema.json" ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e

C=https://raw.githubusercontent.com/usnistgov/oscal-content/5006f18c8047643eaa70e35dd0d20a58bcc41856/nist.gov
get $C/AI100-1/ver1/json/NIST_AI-RMF_v1_catalog.json "$D/catalogs/NIST_AI-RMF_v1_catalog.json" 09de09ecd15f861c4ec05aa192872dc2faafc3bef41c4bc57e19247e84f92545
get $C/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json "$D/catalogs/NIST_SP-800-53_rev5_catalog.json" 64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb

curl -fsSL --retry 3 -o "$D/oscal-cli.zip" \
  https://repo1.maven.org/maven2/dev/metaschema/oscal/oscal-cli-enhanced/3.2.0/oscal-cli-enhanced-3.2.0-oscal-cli.zip
echo "ae8cfe901ace8bb14fa757afec121cb0def5e9e6  $D/oscal-cli.zip" | sha1sum -c - >/dev/null
rm -rf "$D/oscal-cli" && mkdir "$D/oscal-cli" && unzip -q "$D/oscal-cli.zip" -d "$D/oscal-cli"

get https://github.com/CycloneDX/cyclonedx-cli/releases/download/v0.33.1/cyclonedx-linux-x64 "$D/cyclonedx" bfc8b2538da86fe239bc53658bbb63c1c8c510a293c1e6891aa5bea5d3c58746
chmod +x "$D/cyclonedx" "$D/oscal-cli/bin/oscal-cli"

A=$(cd "$D" && pwd)
echo "ATTESTIX_OSCAL_CLI=$A/oscal-cli/bin/oscal-cli"
echo "ATTESTIX_OSCAL_SCHEMAS=$A/schemas"
echo "ATTESTIX_NIST_CATALOGS=$A/catalogs"
echo "ATTESTIX_CYCLONEDX_CLI=$A/cyclonedx"
