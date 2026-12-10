"""Local-only Anvil fixture transport. Run forge test first to build the artifacts."""
import json
import socket
import subprocess
import time
from contextlib import contextmanager
from dataclasses import astuple, dataclass, replace
from pathlib import Path

import requests
from eth_abi import encode, decode
from eth_keys import keys
from eth_utils import keccak, to_checksum_address

ROOT = Path(__file__).resolve().parents[2]
EP = '0x433709009B8330FDa32311DF1C2AFA402eD8D009'
PQ = '0xa0Cb889707d426A7A386870A03bc70d1b0697598'
RECIPIENT = '0x006217c47ffa5eb3f3c92247fffe22ad998242c5'
PK = bytes.fromhex('22' * 16 + 'fe60d63c6af3cf61d216257da54c0aa4')
MODE = bytes.fromhex('01' + '00' * 31)
OPMODE = bytes.fromhex('01000000000078210002' + '00' * 22)
OP = '(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)'
CALLS = '(address,uint256,bytes)[]'
KEY = 0xA11CE
NEXT = 0xB0B01
ZERO = '0x' + '00' * 20
GWEI = 10**9


def hx(data):
    return '0x' + data.hex()


def raw(data):
    return bytes.fromhex(data[2:])


def private(n):
    return keys.PrivateKey(n.to_bytes(32, 'big'))


def address(n):
    return private(n).public_key.to_checksum_address()


def args(name, types=(), values=()):
    return keccak(text=f"{name}({','.join(types)})")[:4] + encode(types, values)


def packed(high, low):
    return ((high << 128) | low).to_bytes(32, 'big')


@dataclass(frozen=True)
class UserOp:
    sender: str
    nonce: int
    init: bytes = b''
    calldata: bytes = b''
    limits: bytes = packed(600_000, 300_000)
    pvg: int = 50_000
    fees: bytes = packed(GWEI, 2 * GWEI)
    paymaster: bytes = b''
    signature: bytes = b''


def bundle(ops, beneficiary):
    return args('handleOps', [OP + '[]', 'address'], [[astuple(op) for op in ops], beneficiary])


def rotation(sender, signing_key=KEY, next_key=NEXT, calls=(), **fields):
    execution = encode([CALLS, 'bytes'], [calls, raw(address(next_key))])
    return UserOp(sender, int(address(signing_key), 16) << 64,
                  calldata=args('execute', ['bytes32', 'bytes'], [OPMODE, execution]), **fields)


def fixture_op(seq):
    data = args('execute', ['bytes32', 'bytes'], [MODE, encode([CALLS], [[(RECIPIENT, 1, b'')]])])
    signatures = (ROOT / 'test/fixtures/lean_sphincs_entrypoint_ops.bin').read_bytes()
    return UserOp(PQ, seq, calldata=data, signature=signatures[7740*seq:7740*(seq+1)])


class Lab:
    def __init__(self, url, fork):
        self.url, self.fork = url, fork
        self.http = requests.Session()
        self.sender, self.beneficiary, *_ = self.rpc('eth_accounts')
        self.large = 30_000_000 if fork == 'amsterdam' else 16_000_000

    def rpc(self, method, *params):
        response = self.http.post(self.url, json=dict(jsonrpc='2.0', id=1, method=method, params=params), timeout=120)
        response.raise_for_status()
        result = response.json()
        if 'error' in result:
            raise RuntimeError(method, result['error'])
        return result['result']

    def balance(self, who):
        return int(self.rpc('eth_getBalance', who, 'latest'), 16)

    def call(self, to, data, returns, **extra):
        result = self.rpc('eth_call', {'from': self.sender, 'to': to, 'data': hx(data), **extra}, 'latest')
        return decode(returns, raw(result))

    def tx(self, to, data=b'', gas=None, value=0, expect=True):
        tx = dict(data=hx(data), gas=hex(gas or self.large), value=hex(value), gasPrice=hex(GWEI))
        tx['from'] = self.sender
        if to:
            tx['to'] = to
        digest = self.rpc('eth_sendTransaction', tx)
        receipt = self.rpc('eth_getTransactionReceipt', digest)
        assert int(receipt['status'], 16) == expect, (digest, receipt)
        return receipt

    def deploy(self, name, suffix=b''):
        art = json.loads((ROOT / 'out' / (name + '.sol') / (name + '.json')).read_text())
        gas = 90_000_000 if self.fork == 'amsterdam' else self.large
        return self.tx(None, raw(art['bytecode']['object']) + suffix, gas=gas)['contractAddress']

    def install_ep(self, name='EntryPoint'):
        deployed = self.deploy(name)
        self.rpc('anvil_setCode', EP, self.rpc('eth_getCode', deployed, 'latest'))

    def deposit(self, who):
        self.tx(EP, args('depositTo', ['address'], [who]), value=10**18)

    def deposit_of(self, who):
        return self.call(EP, args('balanceOf', ['address'], [who]), ['uint256'])[0]

    def proxy(self, implementation, init):
        return self.deploy('ERC1967Proxy', encode(['address', 'bytes'], [implementation, init]))

    def bunker(self, name='BunkerAccount', sibling=ZERO):
        addr = self.proxy(self.deploy(name), args('initialize', ['address', 'address'], [address(KEY), sibling]))
        self.deposit(addr)
        return addr

    def pq(self):
        # Preserve the verifying address baked into the fixture. Copy a normally initialized
        # ERC1967 proxy's code and three populated slots into the fixture genesis account.
        verifier = self.deploy('LeanSphincsVerifierUnrolled')
        template = self.proxy(self.deploy('LeanSphincsAccount'), args('initialize', ['bytes32', 'address'], [PK, verifier]))
        def namespace(label):
            return int.from_bytes(keccak((int.from_bytes(keccak(text=label),'big')-1).to_bytes(32,'big')), 'big') & ~255
        slots = [int.from_bytes(keccak(text='eip1967.proxy.implementation'), 'big')-1,
                 namespace('openzeppelin.storage.Initializable'), namespace('bunker.storage.LeanSphincsAccount'),
                 namespace('bunker.storage.LeanSphincsAccount')+1]
        self.rpc('anvil_setCode', PQ, self.rpc('eth_getCode', template, 'latest'))
        for slot in slots:
            word = self.rpc('eth_getStorageAt', template, hex(slot), 'latest')
            self.rpc('anvil_setStorageAt', PQ, hex(slot), word)
        self.rpc('anvil_setBalance', PQ, hex(5 * 10**18))
        self.rpc('anvil_setBalance', RECIPIENT, '0x1')
        self.deposit(PQ)
        self.tx(EP, bundle([fixture_op(0)], self.beneficiary))
        assert self.nonce(PQ, 0) == 1

    def nonce(self, sender, lane):
        return self.call(EP, args('getNonce', ['address','uint192'], [sender,lane]), ['uint256'])[0]

    def signer(self, who, slot=0):
        return to_checksum_address(self.call(who, args('signer', ['uint8'], [slot]), ['address'])[0])

    def digest(self, op):
        return self.call(EP, args('getUserOpHash', [OP], [astuple(op)]), ['bytes32'])[0]

    def sign(self, op, key):
        sig = private(key).sign_msg_hash(self.digest(op)).to_bytes()
        return replace(op, signature=sig[:64] + bytes([27+sig[64]]))

    def trace(self, receipt):
        return self.rpc('debug_traceTransaction', receipt['transactionHash'],
                        {'disableStorage':True, 'disableStack':True, 'enableMemory':False})


@contextmanager
def node(fork):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        port = sock.getsockname()[1]
    url = f'http://127.0.0.1:{port}'
    proc = subprocess.Popen(['anvil','--silent','--host','127.0.0.1','--port',str(port),'--chain-id','31337',
                             '--hardfork',fork,'--gas-limit','120000000','--base-fee','0',
                             '--timestamp','1800000000','--steps-tracing'], stdout=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                lab = Lab(url, fork)
                break
            except requests.ConnectionError:
                if proc.poll() is not None:
                    raise RuntimeError('Anvil exited during startup')
                time.sleep(.05)
        else:
            raise RuntimeError('Anvil startup timed out')
        yield lab
    finally:
        proc.terminate()
        proc.wait(timeout=10)
