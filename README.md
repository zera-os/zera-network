# Zera Network

**Network status: active operations have ceased.**

The Zera Network voted through governance to cease active operations following the security incident. The decision also reflected limited network activity and long-term concerns about the need for post-quantum security.

This repository preserves the network's source code and shutdown archives for public reference, historical review, and independent analysis.

## Shutdown archives

| File | Contents |
| --- | --- |
| [blockchain.tar.gz](blockchain.tar.gz) | Gzip-compressed archive of the blockchain state used by a validator at the time of shutdown. It contains the validator's RocksDB database directories under `blockchain/`. |
| [zera-mainnet-chain-0-4613.pb](zera-mainnet-chain-0-4613.pb) | Protocol Buffers export of the network's recorded transaction history, covering mainnet blocks **0 through 4613**, inclusive. |

The state archive provides the validator's stored blockchain state. The protobuf export preserves the recorded chain history for inspection and analysis.

SHA-256 checksums for both files are recorded in [SHA256SUMS](SHA256SUMS). After downloading the files and checksum manifest, verify them on Linux with:

```sh
sha256sum -c SHA256SUMS
```

Extract the validator state archive with:

```sh
tar -xzf blockchain.tar.gz
```

This creates a `blockchain/` directory containing the archived database files.

## Source code and data formats

The retained validator implementation is written in C++17 and uses RocksDB, gRPC, Protocol Buffers, and WasmEdge. The [Dockerfile](Dockerfile) and [CMakeLists.txt](CMakeLists.txt) describe its build environment.

Protocol definitions are available in [z_validator/proto](z_validator/proto). Use compatible schemas when reading historical records: `BaseTXN` field 14 was historically `sc_fee_address` and remains reserved; `fee_payer` uses field 15. Incompatible schemas can misinterpret older blocks.

## License

Zera-authored software in this repository is released under [The Unlicense](LICENSE.md), a public-domain dedication permitting use, modification, and redistribution for any purpose, without warranty. Third-party components retain their respective licenses and notices.

The [Rules of Engagement](rules-of-engagement.md) are retained as a reference for the network's service and participation terms. They do not add restrictions to the software license.

Thank you to the contributors, validators, and community members who supported Zera Network.
