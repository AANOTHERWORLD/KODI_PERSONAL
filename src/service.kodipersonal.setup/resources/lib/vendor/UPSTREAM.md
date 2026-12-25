# Bundled certificate-generation dependencies

These unmodified runtime source files and upstream license texts are from the
following pinned upstream Git trees (each file was verified against its Git
blob SHA before packaging). No native Python extensions or runtime downloads
are used. Test/example files outside the runtime packages are excluded.

- ecdsa 0.19.1: https://github.com/tlsfuzzer/python-ecdsa/tree/python-ecdsa-0.19.1
  tree 2a6593d840ad153a16ebdd4f9b772b290494f3e3; see LICENSE.ecdsa.
  Source checkout may report version 0+unknown without versioneer build metadata.
- asn1crypto 1.5.1: https://github.com/wbond/asn1crypto/tree/1.5.1
  tree 835365ca6744c7afee793f050faf0a91ddb140b7; see LICENSE.asn1crypto.
- six 1.17.0: https://github.com/benjaminp/six/tree/1.17.0
  tree ebd9b3af90247b8858d415a05e96e9ee61e48d07; see LICENSE.six.

The pure Python ECDSA implementation is used ONLY for creating a fresh P-256
private key and a single self-signed certificate per pairing session; no
attacker-chosen signing requests or long-term key are exposed. All network
handshakes, record encryption and authentication use the platform's native
Python ssl (TLS 1.2 or higher). Fingerprints are derived with SHA-256.
