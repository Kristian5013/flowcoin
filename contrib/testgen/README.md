# Test vector generators

The expected values in the tests come from sources independent of the code
under test. These scripts write the files in `src/test/data`, which the
build compiles into `test_flowcoin`. Each file starts with a comment that
names its source, the commit it was taken from and its format.

| File                        | Source                                 | Script                          |
|-----------------------------|----------------------------------------|---------------------------------|
| `arith_uint256_vectors.txt` | Python's integers                      | `gen_arith_uint256_vectors.py`  |
| `asert_vectors.txt`         | Bitcoin Cash Node's aserti3-2d vectors | `gen_asert_vectors.py`          |
| `bip324_packets.txt`        | BIP 324's test vectors                 | `gen_bip324_vectors.py`         |
| `hmac_sha3_acvp.txt`        | NIST's ACVP server                     | `gen_hmac_sha3_acvp_vectors.py` |
| `mlkem768_acvp.txt`         | NIST's ACVP server                     | `gen_mlkem_acvp_vectors.py`     |

The scripts check what they read: the HMAC cases against Python's `hmac`
module, every aserti3-2d target against their own aserti3-2d, and the
layout of every ML-KEM key. Their output does not change from run to run,
so running one again must give the committed file byte for byte.

## Regenerating the files

The commands below run from the root of the repository and download the
sources into a scratch directory.

```sh
repo=$PWD
cd "$(mktemp -d)"

# The arith_uint256 operations and the compact encoding, from a fixed seed.
"$repo"/contrib/testgen/gen_arith_uint256_vectors.py > "$repo"/src/test/data/arith_uint256_vectors.txt

# aserti3-2d, from https://gitlab.com/bitcoin-cash-node/bchn-sw/qa-assets.
qa=1e153d75cdaaa21ca3988977e946a538c74751a2
runs=$(seq -f run%02g 12)
for run in $runs; do
    curl -fsSLO https://gitlab.com/bitcoin-cash-node/bchn-sw/qa-assets/-/raw/$qa/test_vectors/aserti3-2d/$run
done
"$repo"/contrib/testgen/gen_asert_vectors.py $qa $runs > "$repo"/src/test/data/asert_vectors.txt

# BIP 324 packet encryption, from https://github.com/bitcoin/bips.
bips=713f000a20421a54b29cd8ab89e711eef1fbccb9
curl -fsSLO https://raw.githubusercontent.com/bitcoin/bips/$bips/bip-0324/packet_encoding_test_vectors.csv
"$repo"/contrib/testgen/gen_bip324_vectors.py $bips packet_encoding_test_vectors.csv \
    > "$repo"/src/test/data/bip324_packets.txt

# HMAC-SHA3 and ML-KEM-768, from https://github.com/usnistgov/ACVP-Server.
acvp=c719d09ba78c58c8a2083f0967c23fafb2e088bc
for name in HMAC-SHA3-256-1.0 HMAC-SHA3-256-2.0 HMAC-SHA3-512-1.0 HMAC-SHA3-512-2.0 \
            ML-KEM-keyGen-FIPS203 ML-KEM-encapDecap-FIPS203; do
    curl -fsSL -o $name.json \
        https://raw.githubusercontent.com/usnistgov/ACVP-Server/$acvp/gen-val/json-files/$name/internalProjection.json
done
"$repo"/contrib/testgen/gen_hmac_sha3_acvp_vectors.py $acvp HMAC-SHA3-*.json \
    > "$repo"/src/test/data/hmac_sha3_acvp.txt
"$repo"/contrib/testgen/gen_mlkem_acvp_vectors.py $acvp ML-KEM-keyGen-FIPS203.json ML-KEM-encapDecap-FIPS203.json \
    > "$repo"/src/test/data/mlkem768_acvp.txt
```
