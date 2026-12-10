"""Run from the repo root after forge test. --raw saves full RPC receipts and opcode traces."""
import argparse
import gzip
import json
from pathlib import Path

from eth_abi import decode
from eth_utils import keccak
from anvil_lab import EP, KEY, NEXT, PQ, address, args, bundle, fixture_op, hx, node, raw, rotation


def observe(lab, name, bunker, ops, gas, expected=True, raw_dir=None):
    before = [lab.deposit_of(a) for a in [bunker, PQ]]
    beneficiary = lab.balance(lab.beneficiary)
    sender = lab.balance(lab.sender)
    lane = int(address(KEY),16)
    initial_slots = [lab.signer(bunker,i) for i in range(2)]
    initial_nonce = lab.nonce(bunker,lane)
    pq_seq = lab.nonce(PQ,0)
    receipt = lab.tx(EP,bundle(ops,lab.beneficiary),gas,expect=expected)
    trace = lab.trace(receipt)
    if raw_dir:
        raw_dir.mkdir(exist_ok=True, parents=True)
        with gzip.open(raw_dir / (name + '.json.gz'), 'wt') as out:
            json.dump(dict(receipt=receipt,trace=trace),out,separators=(',',':'))
    debits = [v-lab.deposit_of(a) for v,a in zip(before,[bunker,PQ])]
    payout = lab.balance(lab.beneficiary)-beneficiary
    used = int(receipt['gasUsed'],16)
    price = int(receipt['effectiveGasPrice'],16)
    assert sender-lab.balance(lab.sender) == used*price
    assert sum(debits) == payout
    events = {}
    for log in receipt['logs']:
        if log['topics'][0] == hx(keccak(text='UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)')):
            who = 'B' if int(log['topics'][2],16)==int(bunker,16) else 'PQ'
            _,success,cost,units = decode(['uint256','bool','uint256','uint256'],raw(log['data']))
            expected_cost = debits[0 if who=='B' else 1]
            assert cost == expected_cost and cost == units * price
            events[who] = dict(gas=units,wei=cost,success=success)
    if expected:
        assert events['PQ']['success'] and events['B']['success'] == ('app-revert' not in name)
        assert [lab.signer(bunker,i) for i in range(2)] == [address(NEXT), initial_slots[1]]
        assert lab.nonce(bunker,lane) == initial_nonce+1 and lab.nonce(PQ,0)==pq_seq+1
    else:
        assert b'AA95 out of gas' in raw('0x'+trace['returnValue'].removeprefix('0x'))
        assert not events and debits == [0,0]
        assert [lab.signer(bunker,i) for i in range(2)] == initial_slots
        assert lab.nonce(bunker,lane)==initial_nonce and lab.nonce(PQ,0)==pq_seq
    steps=trace['structLogs']
    stores=[{**s,'nextGas':steps[i+1]['gas'],'nextReservoir':steps[i+1].get('stateGasReservoir')}
            for i,s in enumerate(steps) if s['op']=='SSTORE']
    return dict(name=name,gasLimit=gas,gasUsed=used,effectiveGasPrice=price,events=events,
                debitWei=debits,payoutWei=payout,bundlerFeeWei=used*price,tx=receipt['transactionHash'],
                status=receipt['status'],receiptStateFields={k:v for k,v in receipt.items() if 'state' in k.lower()},
                traceReturn=trace['returnValue'],stores=stores)


def run(fork, ep, raw_dir):
    rows=[]
    with node(fork) as lab:
        lab.install_ep(ep)
        lab.pq()
        bunker=lab.bunker()
        ordinary=lab.sign(rotation(bunker),KEY)
        # Unknown selector on the account deliberately reverts during application execution.
        reverting=lab.sign(rotation(bunker,calls=[(bunker,0,b'\xff'*4)]),KEY)
        pq=fixture_op(1)
        aa95_gas = 720_000 if fork == 'amsterdam' else 540_000
        scenarios=[('B-PQ',[ordinary,pq],lab.large),('PQ-B',[pq,ordinary],lab.large),
                   ('app-revert',[reverting,pq],lab.large),('AA95',[ordinary,pq],aa95_gas)]
        if fork=='amsterdam':
            scenarios.extend([('empty',[ordinary,pq],2_000_000),('partial',[ordinary,pq],2**24+50_000)])
        for case,ops,gas in scenarios:
            snap=lab.rpc('evm_snapshot')
            rows.append(observe(lab,f'{fork}-{ep}-{case}',bunker,ops,gas,case!='AA95',raw_dir))
            assert lab.rpc('evm_revert',snap)
    return rows


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('--raw',type=Path)
    cli.add_argument('--out',type=Path,required=True)
    ns=cli.parse_args()
    rows=[]
    for fork,ep in [('osaka','EntryPoint'),('amsterdam','EntryPoint'),('amsterdam','EntryPoint8037Accounting')]:
        rows.extend(run(fork,ep,ns.raw))
    ns.out.write_text(json.dumps(rows,indent=2)+'\n')
