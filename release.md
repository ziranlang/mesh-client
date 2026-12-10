# Mesh signed releases

`release.c` implements the released signed-release codec. `release.ts` supplies
the public types and thin native bindings. JSON spans and byte-oriented string
decoding use the JSON module's public C header. Hashing, hex and UTF-8 validation
use the shared Crypto, Bytes and Text modules. Linux, Android and WebAssembly
build the same source. See the [source review](audit/release.md).

It has no
transport: parsing is pure, and signature verification is injected as
`verify(signature, publicKey, message)` over decoded byte arrays, so no
signing service is bound by importing the module.

| Original `mesh_client` API | Ziran API |
| --- | --- |
| `MESH_RELEASE_ARTIFACTS` | `RELEASE_ARTIFACTS` (2) |
| `MESH_RELEASE_DEPENDENCIES` | `RELEASE_DEPENDENCIES` (16) |
| `MESH_RELEASE_JSON_LIMIT` | `RELEASE_JSON_LIMIT` (65,536) |
| `MeshReleaseArtifact` | `ReleaseArtifact` |
| `MeshReleaseDependency` | `ReleaseDependency` |
| `MeshRelease` | `MeshRelease` |
| `MeshReleaseVerify` | `ReleaseVerify` |
| `MeshVersionValid` | `versionValid` |
| `MeshIdentifierValid` | `identifierValid` |
| `MeshHashValid` | `hashValid` |
| `MeshCompare` | `compare` |
| `MeshSha256Matches` | `sha256Matches` |
| `MeshParseRelease` | `parseRelease` |

`parseRelease(json, publicHex, maximumSize, verify)` parses with the ported
original scanner: the first literal field spelling is selected, duplicate
members retain their original order,
strings cap at the JSON limit, hex strings decode by nibble, numbers scan
with the original float loop, and nesting stays within the original depth of
64. The public key must decode to exactly 32 bytes; an unusable key reports
an invalid release without calling `verify` at all.

The canonical signed message is
`mesh-zib-release-v2` followed by the app ID, sequence, version, runtime,
host API, module API, data schema and key ID, then the artifact count and
each artifact's variant, SHA-256 and size, then the dependency count and each
dependency's app ID, version, SHA-256 and size, one field per line. A
rejected signature still tries the released legacy message: the 19
leading bytes are replaced with `daochi-zib-release-v2` and verification
runs again. Both failures leave the release invalid; either success accepts
it. The parser does not enforce a clock-based retirement date for that domain.

Validation preserves the original bounds. The JSON document stays within
65,536 bytes. Versions are exactly three dot-separated decimal components
without leading zeros. Identifiers are 1..63 bytes of letters, digits, `.`,
`_` or `-`, starting with a letter or digit. Hashes are exactly 64 lower-case
hex characters. Artifact and dependency sizes are at least 8 and at most
`maximumSize`; at most 2 artifacts (module and standalone variants) and at
most 16 dependencies are kept, with dependencies strictly ascending by the
original byte-order `compare` and never equal to the release's own app ID.
Trailing whitespace after the final `}` is accepted. An invalid release is
fully zeroed: empty strings, zero numbers and empty lists.

`sha256Matches` hashes the UTF-8 bytes of a text and compares against a
lower-case hex digest without early exit, matching the original constant-time
intent for release checking.
