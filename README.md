# evm-abi-lab

Keccak-256, Solidity ABI encoding and decoding, function selectors, event logs and calldata gas, in pure Python with no dependencies. Plus the part that makes the rest worth trusting: it reads real mainnet blocks over free public endpoints and reports what it could and could not decode.

A block explorer tells you what a transaction called. This is the layer underneath, written from the specifications, and then held against 518 real transactions and 1,469 real logs to see where it breaks.

## What it does

- **Keccak-256** from the Keccak reference. Ethereum uses the original `0x01` padding, not the `0x06` padding of NIST SHA3-256, so `hashlib.sha3_256` cannot compute selectors.
- **ABI encoding and decoding** for `uint<M>`, `int<M>`, `address`, `bool`, `bytes<M>`, `bytes`, `string`, arrays, fixed arrays and tuples, including nested dynamic types such as `uint256[][]` and `(uint256,string)[]`.
- **Function selectors** and a registry of 95 well-known functions with parameter names (ERC-20, ERC-721, ERC-1155, ERC-4626, WETH, EIP-2612 permit, Ownable, AccessControl, Uniswap V2 router and pair, Uniswap V3 SwapRouter, Universal Router, Aave V3, Lido, UUPS proxies, common staking and vault functions).
- **Calldata decoding that checks itself.** Every decode is re-encoded and compared with the original bytes. When a signature does not explain all the bytes, that is reported instead of hidden: a known selector does not promise the calldata fits it.
- **Event logs.** A registry of 40 event signatures, decoded into named arguments, with the indexed arguments read from the topics. `Transfer(address,address,uint256)` is emitted by both ERC-20 and ERC-721 with the same topic, so entries are matched on the shape of the log: ERC-20 keeps `value` in `data`, ERC-721 makes `tokenId` a third topic.
- **Selector and topic resolution** against the public 4byte directory, where a candidate signature is accepted only if the arguments decode from the bytes and re-encode back to them exactly. An inferred event mask is accepted only if the remaining arguments decode from `data` exactly, and is marked ambiguous when more than one mask fits.
- **Calldata gas** at the EIP-2028 rates, plus intrinsic gas per transaction.
- **A read-only JSON-RPC client** with batching and endpoint rotation, so a block plus its receipts costs a handful of round trips instead of one per transaction. No keys, no signing, no state-changing methods.

## The measurement: two real mainnet blocks

Blocks 26,642,763 and 26,642,764, recorded 2026-12-16 and committed as `data/chain_sample.json` (1.5 MB) so every number below reproduces offline.

| What | Result |
| --- | --- |
| Transactions | 518 (375 with calldata, 143 plain transfers) |
| Calldata decoded | **295 of 375 (78.7%)** - 221 from the registry, 74 resolved via 4byte |
| Unknown selector | 80 (44 of those selectors are not in 4byte at all) |
| Decode failures | 0 |
| Re-encode check | **286 of 295 reproduced the original calldata byte for byte** |
| ...the other 9 | known selector, but calldata the signature does not explain, up to 2,560 bytes |
| Intrinsic gas check | **518 of 518 transactions used at least their intrinsic gas** |
| Calldata share of gas used | median 1.5%, mean 2.6%, p90 5.9% |
| Logs decoded | **1,302 of 1,469 (88.6%)** - 1,011 from the registry, 291 resolved via 4byte |
| Logs with no known topic | 162 |

The two checks that matter most are the last two rows of the top half. Re-encoding is a hard test: if the signature is wrong, the arguments usually will not re-encode to the same bytes. Intrinsic gas is a hard invariant: no transaction can use less than 21,000 plus its calldata cost, so a single violation would mean the gas model is wrong. Neither check is decorative - both found something.

**The nine transactions with unexplained bytes are the interesting result.** One is a `transfer(address,uint256)` call carrying 2,628 bytes of calldata where the signature accounts for 64. A decoder that trusts the selector, decodes two arguments and ignores the tail prints a confident, wrong transfer - exactly the kind of output a person then acts on. This one says so instead:

```
warning: 2560 bytes follow the arguments and this signature does not explain them
```

**Where it fails, named.** 80 of 375 transactions had a selector nothing could name. 44 of those selectors have no entry in 4byte at all: unverified contracts and private functions. Another 8 had candidates, none of which fit the bytes, which is what a tuple-typed or mis-registered signature looks like. On the log side, 85 of the 179 unknown topics were unresolvable, and of the 94 that resolved, 49 had more than one possible set of indexed positions - the directory stores the signature but not which arguments the contract marked `indexed`, and every static argument is one word, so the data often cannot tell them apart. The leftmost mask is used and the ambiguity is counted rather than papered over.

The most common calls in the sample, with the gas they actually used:

| Calls | Median gas | Signature |
| --- | --- | --- |
| 173 | 46,109 | `transfer(address,uint256)` |
| 18 | 48,440 | `approve(address,uint256)` |
| 14 | 123,271 | `execute(bytes,bytes[],uint256)` (Universal Router) |
| 9 | 204,215 | `handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)` (ERC-4337) |
| 6 | 57,109 | `transferFrom(address,address,uint256)` |

## What is verified

```
python3 -m unittest discover -s tests -t .
```

99 tests, all passing.

| Check | Result |
| --- | --- |
| Solidity ABI spec examples (`bar`, `baz`, `sam`, `f`) | 4 of 4 encode byte for byte |
| Nested dynamic example `g(uint256[][],string[])` | matches the specification word for word (20 words) |
| The same five examples decoded back | 5 of 5 return their original values |
| Keccak-256 against pycryptodome on random payloads | 500 of 500 identical, including the 136-byte rate boundary (this one test skips if pycryptodome is not installed; `pip install pycryptodome`) |
| Encode then decode round trips | 29 of 29 |
| The `function` type | parsed, encoded as 24 bytes in one word, round-tripped, kept as `function` in the canonical signature (`setCallback(function)` is `8a68ff5b`), and rejected for any value that is not 24 bytes |
| Registry selectors confirmed on 4byte.directory | 41 of 42 (`claim()` was not returned by the API when checked) |
| Random bytes handed to the decoder | 300 blobs, every failure an `AbiError`, no other exception |
| Event topics | pinned against three topics in public use (`Transfer`, `Approval`, V2 `Sync`) |
| ERC-20 vs ERC-721 `Transfer` | told apart by log shape, both directions tested |
| RPC client | batching, per-slot errors, dropped slots, HTTP failure, endpoint rotation, rejected batches - against a local stub server, no network |
| Mask inference | static-only arguments stay ambiguous, a dynamic argument is never inferred as indexed, data length must match exactly |
| Analysis | synthetic sample: trailing bytes counted, intrinsic-gas violation reported, resolved selector used, log counts correct |
| The committed sample | 518 transactions, 0 intrinsic-gas violations, 0 non-trailing re-encode mismatches - a guard against a stale fixture |

## What it does not do

- **No EVM, no simulation.** It decodes bytes and reads receipts. It does not execute a call, read storage, or tell you what a transaction did beyond what its calldata and logs say.
- **Not a complete ABI implementation.** `fixed`/`ufixed` are rejected rather than half-supported. The `function` type is supported as what the ABI says it is, 24 bytes of address and selector in one word; it is not a callback handle this tool can resolve to a target contract. Parameter names come from the registry, not from a contract's JSON ABI.
- **The registry is a convenience list, not an authority.** Selectors collide by design: `withdraw(uint256)` is both WETH and a common staking signature, and only the target contract says which one you are looking at. That is also why a known selector can still be the wrong answer, which the round-trip check catches.
- **An inferred event mask is a guess when the arguments are all static.** It is marked as such and counted separately.
- **4byte is a public directory, not a source of truth.** It is noisy by nature; the re-encode and data-fit checks are what make its answers usable, and they also reject good signatures whose types our parser cannot express.
- **Gas numbers cover calldata only.** No execution gas, storage, access lists or EIP-4844 blobs. The intrinsic-gas check is a floor, not an estimate.
- **Not a security tool.** It bounds-checks lengths and offsets and raises `AbiError` on malformed input, but a decoder is not a sandbox and this one has not been audited.

## Use

```
# Keccak-256 of text, or of hex bytes with --hex
python3 -m abi_lab keccak "transfer(address,uint256)"

# Selector for a signature (uint is canonicalised to uint256)
python3 -m abi_lab selector "transfer(address,uint)"

# Encode a call, decode calldata, price it in gas
python3 -m abi_lab encode "transfer(address,uint256)" --args '["0x1111111111111111111111111111111111111111", 1500000]'
python3 -m abi_lab decode 0xa9059cbb0000000000000000000000001111111111111111111111111111111111111111000000000000000000000000000000000000000000000000000000000016e360
python3 -m abi_lab gas    0xa9059cbb0000000000000000000000001111111111111111111111111111111111111111000000000000000000000000000000000000000000000000000000000016e360

# The registries
python3 -m abi_lab registry --category "Uniswap V3 SwapRouter"
python3 -m abi_lab events --category "Uniswap V2 Pair"

# Read the chain (read-only, free public endpoints)
python3 -m abi_lab tx 0x4d9c513dd7eb341fa7fc17ab4482a26de22d94cfd4bf4bcd8fcfacb1e6fcc7f9 --resolve
python3 -m abi_lab block latest --limit 100

# The measurement, offline, from the committed sample
python3 -m abi_lab sample
python3 tools/chain_measure.py --json
```

Decoding a transfer prints:

```
transfer(address,uint256)  selector 0xa9059cbb  [ERC-20]
  to      address   0x1111111111111111111111111111111111111111
  amount  uint256   1500000
```

Decoding a log prints:

```
Transfer(address,address,uint256)  [ERC-20]  at 0xdac17f958d2ee523a2206206994597c13d831ec7
  from   address          indexed  0x1111111111111111111111111111111111111111
  to     address          indexed  0x2222222222222222222222222222222222222222
  value  uint256                   1500
```

As a library:

```python
from abi_lab import EventRegistry, Registry, Rpc, encode_call, keccak256

calldata = encode_call("transfer(address,uint256)", ["0x" + "11" * 20, 1_500_000])

registry = Registry.load()
print(registry.decode(calldata).render())

transaction = Rpc().get_transaction("0x...")          # read-only
logs = EventRegistry.load()
```

## Reproducing the numbers

```
# Re-record a sample from whatever the chain is doing now (2 blocks, ~20 s)
python3 tools/record_sample.py --blocks 2 --out data/chain_sample.json

# Measure it, offline
python3 tools/chain_measure.py
```

`record_sample.py` writes transactions, receipts, logs and the selector and topic resolutions it looked up, so the analysis needs no network. Point it at a different block range and the same analysis runs there.

## Layout

```
abi_lab/keccak.py      Keccak-256 from the reference
abi_lab/abi.py         type parsing, encoding, decoding, formatting
abi_lab/selectors.py   selectors, the function registry, calldata decoding with a round-trip check
abi_lab/events.py      event topics, the event registry, log decoding and shape matching
abi_lab/gas.py         EIP-2028 calldata gas and intrinsic gas
abi_lab/rpc.py         batched JSON-RPC client with endpoint rotation
abi_lab/resolve.py     4byte resolution with re-encode and mask-fit validation
abi_lab/analyze.py     the measurement over a recorded sample
abi_lab/cli.py         the command line
data/selectors.json    95 function signatures
data/events.json       40 event signatures with their indexed positions
data/chain_sample.json two real blocks, recorded 2026-12-16
tools/record_sample.py record a fresh sample
tools/chain_measure.py measure the committed sample
tests/                 99 tests, no network needed
```

## License

MIT. See `LICENSE`.
