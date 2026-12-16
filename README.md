# evm-abi-lab

Keccak-256, Solidity ABI encoding and decoding, function selectors and calldata gas, in pure Python with no dependencies.

A block explorer tells you what a transaction called. This is the layer underneath: the hash, the selector, the argument encoding, and the gas the calldata costs. Written from the specifications so the numbers can be checked, and so calldata can be decoded offline without an RPC endpoint.

## What it does

- **Keccak-256** implemented from the Keccak reference. Ethereum uses the original `0x01` padding, not the `0x06` padding of NIST SHA3-256, so `hashlib.sha3_256` gives a different digest and cannot compute selectors.
- **ABI encoding and decoding** for `uint<M>`, `int<M>`, `address`, `bool`, `bytes<M>`, `bytes`, `string`, arrays (`T[]`, `T[k]`) and tuples, including nested dynamic types such as `uint256[][]` and `(uint256,string)[]`.
- **Function selectors**: the first four bytes of the Keccak-256 hash of the canonical signature, plus a registry of 42 well-known functions (ERC-20, ERC-721, ERC-1155, WETH, EIP-2612 permit, Ownable, Uniswap V2 Router, Uniswap V3 SwapRouter, Multicall, staking, Aave V3 Pool).
- **Calldata decoding** to named arguments. An unknown selector is not an error: the decoder prints the raw argument words so a transaction can still be read.
- **Calldata gas** at the EIP-2028 rates (4 gas per zero byte, 16 per non-zero byte), plus the transaction's intrinsic gas.

## What is verified

Run the tests:

```
python3 -m unittest discover -s tests -t .
```

47 tests, all passing. The numbers behind them:

| Check | Result |
| --- | --- |
| Solidity ABI spec examples (`bar`, `baz`, `sam`, `f`) | 4 of 4 encode byte for byte |
| Nested dynamic example `g(uint256[][],string[])` | matches the specification word for word (20 words) |
| The same five examples decoded back | 5 of 5 return their original values |
| Keccak-256 against pycryptodome on random payloads | 500 of 500 identical (0 to 400 bytes, including the 136-byte rate boundary) |
| Encode then decode round trips | 29 of 29 (static, dynamic, nested, tuple, fixed and dynamic arrays) |
| Registry selectors confirmed on 4byte.directory | 41 of 42, no mismatches (`claim()` was not returned by the API when checked) |
| Random bytes handed to the decoder | 300 blobs, every failure an `AbiError`, no other exception |

The selector tests also pin 16 selectors that are in wide public use (`0xa9059cbb` for `transfer(address,uint256)`, `0xd0e30db0` for `deposit()`, and so on), written out independently of the code, so a change in the hash or the signature parser fails the suite.

## What it does not do

- **No EVM, no RPC, no network calls.** It decodes bytes you give it and computes costs. It does not read chain state or simulate a call.
- **Not a complete ABI implementation.** `fixed`/`ufixed` and the `function` type are rejected rather than half-supported. Parameter names come from the registry, not from a contract's JSON ABI.
- **Not a security tool.** It bounds-checks lengths and offsets and raises `AbiError` on malformed input, but a decoder is not a sandbox and this one has not been audited.
- **The registry is a convenience list, not an authority.** Selectors collide by design: `withdraw(uint256)` is both WETH and a common staking signature, and only the target contract says which one you are looking at.
- **Gas numbers cover calldata only.** No execution gas, storage, access lists or EIP-4844 blobs, and the EIP-3860 init-code word cost for contract creation is not included.

## Use

```
# Keccak-256 of text, or of hex bytes with --hex
python3 -m abi_lab keccak "transfer(address,uint256)"

# Selector for a signature (uint is canonicalised to uint256)
python3 -m abi_lab selector "transfer(address,uint)"

# Encode a call from a signature and a JSON array of arguments
python3 -m abi_lab encode "transfer(address,uint256)" --args '["0x1111111111111111111111111111111111111111", 1500000]'

# Decode calldata against the registry
python3 -m abi_lab decode 0xa9059cbb0000000000000000000000001111111111111111111111111111111111111111000000000000000000000000000000000000000000000000000000000016e360

# Calldata and intrinsic gas
python3 -m abi_lab gas 0xa9059cbb0000000000000000000000001111111111111111111111111111111111111111000000000000000000000000000000000000000000000000000000000016e360

# List the registry, optionally by category
python3 -m abi_lab registry --category "Uniswap V3 SwapRouter"
```

Decoding the transfer above prints:

```
transfer(address,uint256)  selector 0xa9059cbb  [ERC-20]
  to      address   0x1111111111111111111111111111111111111111
  amount  uint256   1500000
```

As a library:

```python
from abi_lab import Registry, encode_call, keccak256

calldata = encode_call("transfer(address,uint256)", ["0x" + "11" * 20, 1_500_000])
call = Registry.load().decode(calldata)
print(call.entry.signature, call.args)
```

## Layout

```
abi_lab/keccak.py      Keccak-f[1600] and Keccak-256
abi_lab/abi.py         type parsing, encode, decode, formatting
abi_lab/selectors.py   selector computation, registry, calldata decoding
abi_lab/gas.py         EIP-2028 calldata gas and intrinsic gas
abi_lab/cli.py         the command line
data/selectors.json    the registry: signatures and parameter names
tests/                 the suite, including the specification's own vectors
```

Adding a function to the registry is one line in `data/selectors.json`: the selector is computed from the signature at load time, never stored, so a typo in the signature cannot hide behind a stale selector.

## Why this exists

Reading a transaction should not require trusting a website. Every number here comes from a document: the Keccak reference for the hash, the Solidity ABI specification for the encoding, EIP-2028 for the gas rates. Where the implementation and the document disagreed, the tests in `tests/vectors/` were the tiebreaker, and the padding and head-size bugs they caught are the reason the specification's own examples are checked byte for byte.

MIT licensed.
