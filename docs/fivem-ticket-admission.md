# FiveM ticket admission

The Windows FXServer 38781 `initConnect` handler requires a Cfx.re-issued
`cfxTicket2` for standard GTA V admission. It obtains an RSA public key from the
Cfx.re HTTPS ticket endpoint. The ticket's first signature covers the numeric
player GUID and expiry. The second covers those fields, the first signature,
and the extension containing the entitlement hash and JSON claims. Both
signatures use the existing RSA PKCS#1 v1.5 and SHA-1 ticket format. [Stock
admission handler](https://github.com/citizenfx/fivem/blob/8cbec36a01aedf659430869cddaee6ac1c949d08/code/components/citizen-server-impl/src/InitConnectMethod.cpp)
· [Cfx.re endpoint definition](https://github.com/citizenfx/fivem/blob/8cbec36a01aedf659430869cddaee6ac1c949d08/code/client/shared/CnlEndpoint.h)

The Rust verifier uses the same HTTPS key endpoint and accepts a standard
ticket after both signatures pass and its GUID, expiry, game (`gta5`), and
server ID match. It consumes an accepted GUID and expiry pair atomically,
keeps it in memory through the signed expiry, and derives player identifiers
from the signed entitlement hash and identifier claims. The key cache refreshes
after five minutes. The verifier rejects connections if key retrieval fails.
Stock build 38781 uses additional identity providers and exposes hardware
tokens to its server runtime. Those providers and hardware tokens are outside
the Rust ticket verifier. [Stock license identity
provider](https://github.com/citizenfx/fivem/blob/8cbec36a01aedf659430869cddaee6ac1c949d08/code/components/citizen-server-impl/src/LicenseIdentityProvider.cpp)

Signed admission requires the server ID and public `sv_licenseKeyToken` context
from the operator's matching Cfx.re server registration. The client reads
that public context from `info.json` before the connection authentication
step. The verifier receives its expected server ID from the server locally.
Obtaining the registration context from a private registration key is outside
the verifier. [Stock client connection
setup](https://github.com/citizenfx/fivem/blob/8cbec36a01aedf659430869cddaee6ac1c949d08/code/components/net/src/NetLibrary.cpp#L1825-L1846)
· [Stock server licensing
interface](https://github.com/citizenfx/fivem/blob/8cbec36a01aedf659430869cddaee6ac1c949d08/code/components/citizen-server-impl/include/ServerLicensingComponent.h)

The Rust test uses a locally generated RSA public key and synthetic ticket to
exercise both signatures, a matching and mismatching server, GUID mismatch,
expiry, truncated data, and concurrent replay rejection. A separate opt-in
test checks the live public key fetch over HTTPS.
