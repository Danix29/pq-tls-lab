"""End-to-end checks against a real OpenSSL >= 3.5. Skipped if none is available.

The expected sizes come from the standards, not from previous runs:
- ML-KEM-768 encapsulation key 1184 B, ciphertext 1088 B (FIPS 203, Table 3).
- ML-DSA signatures: 44 -> 2420 B, 65 -> 3309 B, 87 -> 4627 B (FIPS 204, Table 2).
- X25519MLKEM768 key share = ML-KEM part || X25519 part (RFC 10024).
"""
import asyncio
import tempfile
import unittest
from pathlib import Path

from pqtls.certs import make_credential, make_slh_dsa_cert_der_len
from pqtls.handshake import TLSServer, handshake
from pqtls.latency import throughput
from pqtls.openssl import OpenSSLError, find_openssl

try:
    OPENSSL = asyncio.run(find_openssl())
except OpenSSLError:
    OPENSSL = None

MLKEM768_EK, MLKEM768_CT = 1184, 1088
EC_POINT_FORMATS_EXT = 8
MLDSA_SIG = {"mldsa44": 2420, "mldsa65": 3309, "mldsa87": 4627}
# CertificateVerify = 4 B handshake header + 2 B scheme + 2 B length + signature.
CERT_VERIFY_OVERHEAD = 8
IW10_BYTES = 14_600


@unittest.skipIf(OPENSSL is None, "OpenSSL >= 3.5 not available")
class Handshake(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workdir = Path(self._tmp.name)

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()

    async def _run(
        self,
        sig: str,
        group: str,
        *,
        intermediates: int = 0,
        ca_alg: str | None = None,
    ):
        assert OPENSSL is not None
        cred = await make_credential(
            OPENSSL, sig, self.workdir, intermediates=intermediates, ca_alg=ca_alg
        )
        async with TLSServer(OPENSSL, cred, group) as server:
            return cred, await handshake(OPENSSL, server)

    async def test_hybrid_key_share_sizes(self) -> None:
        _, classic = await self._run("ecdsa-p256", "X25519")
        _, hybrid = await self._run("ecdsa-p256", "X25519MLKEM768")
        self.assertEqual(hybrid.group, "X25519MLKEM768")
        # OpenSSL only sends ec_point_formats (4 B header + 4 B body) when a pure ECDHE group
        # is offered, so offering X25519MLKEM768 alone drops those 8 bytes (seen with -trace).
        self.assertEqual(
            hybrid.sent["ClientHello"] - classic.sent["ClientHello"],
            MLKEM768_EK - EC_POINT_FORMATS_EXT,
        )
        self.assertEqual(
            hybrid.received["ServerHello"] - classic.received["ServerHello"], MLKEM768_CT
        )

    async def test_mldsa_certificate_verify_size(self) -> None:
        for sig, sig_len in MLDSA_SIG.items():
            with self.subTest(sig=sig):
                _, r = await self._run(sig, "X25519MLKEM768")
                self.assertEqual(r.peer_signature, sig)
                self.assertEqual(r.received["CertificateVerify"], sig_len + CERT_VERIFY_OVERHEAD)

    async def test_intermediate_ca_chain_verified_and_exceeds_iw10(self) -> None:
        cred, r = await self._run("mldsa65", "X25519MLKEM768", intermediates=1)
        self.assertEqual(r.peer_signature, "mldsa65")
        self.assertGreater(cred.chain_der_len, cred.cert_der_len)
        self.assertGreater(r.received["Certificate"], cred.chain_der_len)
        self.assertGreater(r.bytes_read, IW10_BYTES)

    async def test_mixed_chain_ecdsa_leaf_mldsa65_ca(self) -> None:
        cred, r = await self._run(
            "ecdsa-p256", "X25519MLKEM768", intermediates=1, ca_alg="mldsa65"
        )
        self.assertEqual(cred.ca_alg, "mldsa65")
        self.assertGreater(r.received["Certificate"], cred.chain_der_len)
        self.assertGreater(r.received["Certificate"], 5000)

    async def test_s_time_is_forced_to_server_group(self) -> None:
        assert OPENSSL is not None
        cred = await make_credential(OPENSSL, "ed25519", self.workdir)
        async with TLSServer(OPENSSL, cred, "X25519MLKEM768") as server:
            t = await throughput(OPENSSL, server, 1, self.workdir)
            self.assertGreater(t.connections, 0)
            # Negative control: a client limited to X25519 must not complete any handshake.
            server.group = "X25519"
            with self.assertRaises(OpenSSLError):
                await throughput(OPENSSL, server, 1, self.workdir)

    async def test_slh_dsa_cert_der_sizes_exceed_fips205_sig(self) -> None:
        assert OPENSSL is not None
        for alg, sig_len in (("slh-dsa-sha2-128s", 7856), ("slh-dsa-sha2-128f", 17088)):
            with self.subTest(alg=alg):
                der_len = await make_slh_dsa_cert_der_len(OPENSSL, alg, self.workdir)
                self.assertGreater(der_len, sig_len)


if __name__ == "__main__":
    unittest.main()
