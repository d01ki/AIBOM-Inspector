# The BOM of somebody else

An invented vendor describes an invented assistant. The same content in five states:

| Command, in this directory | Result | Exit code |
|---|---|---|
| `aibom import-bom vendor.cdx.json --key vendor.pub.pem` | verified | 0 |
| `aibom import-bom vendor.cdx.json` | not verified: a key inside of a document proves nothing | 0 |
| `aibom import-bom unsigned.cdx.json` | unsigned | 0 |
| `aibom import-bom unsigned.cdx.json --signature unsigned.cdx.json.sig --key vendor.pub.pem` | verified, by a file made with `openssl dgst -sha256 -sign` | 0 |
| `aibom import-bom unsigned.cdx.json --key vendor.pub.pem` | unsigned, but a signature was expected | 1 |
| `aibom import-bom changed.cdx.json` | failed: a version was changed after signing | 1 |
| `aibom import-bom malformed.cdx.json` | malformed | 2 |

The private key was thrown away. See [bom-import.md](../../docs/bom-import.md).
