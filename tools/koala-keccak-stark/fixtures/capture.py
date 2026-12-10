"""Replay four upstream and four BunkerAccount signatures with the pinned verifier."""
import collections
import hashlib
import pathlib
import re
import struct
import urllib.request

from Crypto.Hash import keccak

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[2]
REV = "164608fbb6652e77625b1d024ab85a8c738d808e"
BASE = f"https://raw.githubusercontent.com/ethereum/lean-sphincs/{REV}/evm/"

def load(name):
    with urllib.request.urlopen(BASE + name) as response:
        return response.read()

def hex_fixture(name):
    return [bytes.fromhex(line) for line in (REPO / "test/fixtures" / name).read_text().splitlines()]

source = load("sphincs.py")
namespace = {"__name__": "pinned_sphincs"}
exec(compile(source, f"{REV}/evm/sphincs.py", "exec"), namespace)
reference = namespace["keccak256"]
records = []

def record(data):
    digest = reference(data)
    records.append((data, digest))
    return digest

namespace["keccak256"] = record
vectors = []
sol = load("test/LeanSphincs.t.sol").decode()
pattern = r'check\("python_key(\d_\d)", (0x\w+), (0x\w+), (0x\w+), (0x\w+),\s*hex"(\w+)"'
for label, p, root, m0, m1, signature in re.findall(pattern, sol):
    pk = bytes.fromhex(p[2:38] + root[2:38])
    message = bytes.fromhex(m0[2:] + m1[2:10])
    vectors.append(("upstream-" + label, pk, message, bytes.fromhex(signature)))
assert len(vectors) == 4
pk, sig = hex_fixture("lean_sphincs_known_answer.hex")
pk2, s1, s2 = hex_fixture("lean_sphincs_end_to_end.hex")
local = (REPO / "test/LeanSphincsAccount.t.sol").read_text()
for label, key, signature in [("KAT_MESSAGE",pk,sig), ("DIGEST_1",pk2,s1), ("DIGEST_2",pk2,s2)]:
    digest = re.search(rf"{label} = 0x([0-9a-f]{{64}});",local)[1]
    vectors.append((label,key,bytes.fromhex(digest)+bytes(4),signature))
ops = (REPO / "test/fixtures/lean_sphincs_entrypoint_ops.bin").read_bytes()
vectors.append(("ERC1271",pk2,keccak.new(digest_bits=256,data=b"leanSPHINCS-1271").digest()+bytes(4),ops[6*5646:7*5646]))
assert len({v[3] for v in vectors}) == 8

blobs = []
for label, key, message, signature in vectors:
    records.clear()
    if not namespace["verify"](key, message, signature):
        raise ValueError(f"{label} verification failed")
    assert len(records) == 812 and sum(len(m)//136+1 for m,_ in records)==829
    blob = b"".join(struct.pack("<H",len(data))+data+digest for data,digest in records)
    blobs.append(blob)
    print(label, hashlib.sha256(blob).hexdigest(), sorted(collections.Counter(len(m) for m,_ in records).items()))
(HERE/"key0-0.calls").write_bytes(blobs[0])
(HERE/"seven-more.calls").write_bytes(b"".join(blobs[1:]))
